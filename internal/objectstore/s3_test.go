package objectstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSigV4DeterministicVector(t *testing.T) {
	fixedTime := time.Date(2026, 12, 26, 15, 4, 5, 0, time.UTC)
	payload := []byte("hello sigv4")
	payloadSum := sha256.Sum256(payload)
	payloadHex := hex.EncodeToString(payloadSum[:])

	req, err := http.NewRequest(http.MethodPut, "https://my-bucket.oss-cn-hangzhou.aliyuncs.com/knote/prod/blobs/sha256/ab/ab12?versionId=1&a=b%20c", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")

	creds := s3Credentials{
		AccessKeyID:     "AKIAEXAMPLE123",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		SessionToken:    "IQoJb3JpZ2luX2VjECSessionToken",
	}
	if err := signS3Request(req, creds, "cn-hangzhou", fixedTime, payloadHex); err != nil {
		t.Fatalf("signS3Request: %v", err)
	}

	if got := req.Header.Get("X-Amz-Date"); got != "20261226T150405Z" {
		t.Fatalf("X-Amz-Date = %q, want 20261226T150405Z", got)
	}
	if got := req.Header.Get("X-Amz-Content-Sha256"); got != payloadHex {
		t.Fatalf("X-Amz-Content-Sha256 = %q, want %q", got, payloadHex)
	}
	if got := req.Header.Get("X-Amz-Security-Token"); got != creds.SessionToken {
		t.Fatalf("X-Amz-Security-Token = %q, want %q", got, creds.SessionToken)
	}

	// Independently compute expected signature per AWS SigV4 specification.
	canonicalRequest := strings.Join([]string{
		"PUT",
		"/knote/prod/blobs/sha256/ab/ab12",
		"a=b%20c&versionId=1",
		"content-type:application/octet-stream\n" +
			"host:my-bucket.oss-cn-hangzhou.aliyuncs.com\n" +
			"x-amz-content-sha256:" + payloadHex + "\n" +
			"x-amz-date:20261226T150405Z\n" +
			"x-amz-security-token:" + creds.SessionToken + "\n",
		"content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token",
		payloadHex,
	}, "\n")
	crHash := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		"20261226T150405Z",
		"20261226/cn-hangzhou/s3/aws4_request",
		hex.EncodeToString(crHash[:]),
	}, "\n")
	key := deriveSigV4SigningKey(creds.SecretAccessKey, "20261226", "cn-hangzhou", "s3")
	wantSig := hex.EncodeToString(hmacSHA256(key, stringToSign))
	wantAuth := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/20261226/cn-hangzhou/s3/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature=%s",
		creds.AccessKeyID,
		wantSig,
	)
	if got := req.Header.Get("Authorization"); got != wantAuth {
		t.Fatalf("Authorization mismatch:\n got: %s\nwant: %s", got, wantAuth)
	}
}

type fakeS3Server struct {
	mu           sync.Mutex
	objects      map[string][]byte
	corruptKey   string
	accessKey    string
	secretKey    string
	sessionToken string
	region       string
	lastHost     string
	lastPath     string
}

func newFakeS3Server(accessKey, secretKey, sessionToken, region string) (*fakeS3Server, *httptest.Server) {
	f := &fakeS3Server{
		objects:      make(map[string][]byte),
		accessKey:    accessKey,
		secretKey:    secretKey,
		sessionToken: sessionToken,
		region:       region,
	}
	srv := httptest.NewServer(http.HandlerFunc(f.handle))
	return f, srv
}

func (f *fakeS3Server) handle(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read body failed", http.StatusInternalServerError)
		return
	}
	if err := f.verifySigV4(r, body); err != nil {
		http.Error(w, "SignatureDoesNotMatch: "+err.Error(), http.StatusForbidden)
		return
	}

	key := r.Host + r.URL.Path
	f.mu.Lock()
	f.lastHost = r.Host
	f.lastPath = r.URL.Path
	defer f.mu.Unlock()

	switch r.Method {
	case http.MethodPut:
		cp := make([]byte, len(body))
		copy(cp, body)
		f.objects[key] = cp
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		if r.URL.Query().Get("list-type") == "2" {
			prefix := r.URL.Query().Get("prefix")
			cont := r.URL.Query().Get("continuation-token")
			bucketBase := r.Host + strings.TrimRight(r.URL.Path, "/") + "/"
			var keys []string
			for fullKey := range f.objects {
				if !strings.HasPrefix(fullKey, bucketBase) {
					continue
				}
				objKey := strings.TrimPrefix(fullKey, bucketBase)
				if strings.HasPrefix(objKey, prefix) {
					keys = append(keys, objKey)
				}
			}
			sort.Strings(keys)
			start := 0
			if cont != "" {
				if idx, err := strconv.Atoi(cont); err == nil && idx >= 0 && idx <= len(keys) {
					start = idx
				}
			}
			end := len(keys)
			isTrunc := false
			nextTok := ""
			if end-start > 1 {
				end = start + 1
				isTrunc = true
				nextTok = strconv.Itoa(end)
			}
			type itemXML struct {
				Key          string `xml:"Key"`
				LastModified string `xml:"LastModified"`
				Size         int64  `xml:"Size"`
			}
			type listXML struct {
				XMLName               xml.Name  `xml:"ListBucketResult"`
				IsTruncated           bool      `xml:"IsTruncated"`
				NextContinuationToken string    `xml:"NextContinuationToken,omitempty"`
				Contents              []itemXML `xml:"Contents"`
			}
			out := listXML{
				IsTruncated:           isTrunc,
				NextContinuationToken: nextTok,
			}
			lm := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC).Format(time.RFC3339)
			for _, objKey := range keys[start:end] {
				out.Contents = append(out.Contents, itemXML{
					Key:          objKey,
					LastModified: lm,
					Size:         int64(len(f.objects[bucketBase+objKey])),
				})
			}
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusOK)
			_ = xml.NewEncoder(w).Encode(out)
			return
		}
		data, ok := f.objects[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if f.corruptKey == key && len(data) > 0 {
			corrupted := append([]byte(nil), data...)
			corrupted[0] ^= 0xff
			data = corrupted
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	case http.MethodHead:
		data, ok := f.objects[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)
	case http.MethodDelete:
		delete(f.objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (f *fakeS3Server) verifySigV4(r *http.Request, body []byte) error {
	bodySum := sha256.Sum256(body)
	actualPayloadHex := hex.EncodeToString(bodySum[:])
	amzPayloadHex := r.Header.Get("X-Amz-Content-Sha256")
	if amzPayloadHex != actualPayloadHex {
		return fmt.Errorf("payload sha256 mismatch: header=%s actual=%s", amzPayloadHex, actualPayloadHex)
	}
	if f.sessionToken != "" && r.Header.Get("X-Amz-Security-Token") != f.sessionToken {
		return fmt.Errorf("missing or invalid session token")
	}

	amzDate := r.Header.Get("X-Amz-Date")
	ts, err := time.Parse(sigV4TimeFormat, amzDate)
	if err != nil {
		return fmt.Errorf("invalid X-Amz-Date %q: %w", amzDate, err)
	}

	// Clone minimal request and re-sign with server secret to verify exact match.
	cloneURL := *r.URL
	cloneReq, err := http.NewRequest(r.Method, "http://"+r.Host+cloneURL.RequestURI(), nil)
	if err != nil {
		return err
	}
	cloneReq.Host = r.Host
	if ct := r.Header.Get("Content-Type"); ct != "" {
		cloneReq.Header.Set("Content-Type", ct)
	}
	if err := signS3Request(cloneReq, s3Credentials{
		AccessKeyID:     f.accessKey,
		SecretAccessKey: f.secretKey,
		SessionToken:    f.sessionToken,
	}, f.region, ts, actualPayloadHex); err != nil {
		return err
	}
	if r.Header.Get("Authorization") != cloneReq.Header.Get("Authorization") {
		return fmt.Errorf("authorization header mismatch:\n got: %s\nwant: %s", r.Header.Get("Authorization"), cloneReq.Header.Get("Authorization"))
	}
	return nil
}

func TestS3StorePathStyleRoundTripAndIntegrity(t *testing.T) {
	ctx := context.Background()
	fake, srv := newFakeS3Server("test-ak", "test-sk", "test-sts", "cn-hangzhou")
	defer srv.Close()

	store, err := NewS3Store(S3Config{
		Endpoint:        srv.URL,
		Region:          "cn-hangzhou",
		Bucket:          "knote-blobs",
		Prefix:          "prod/kb1",
		AccessKeyID:     "test-ak",
		SecretAccessKey: "test-sk",
		SessionToken:    "test-sts",
		UsePathStyle:    true,
		MaxBlobBytes:    32,
		HTTPClient:      srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewS3Store: %v", err)
	}

	// Non-empty and 0-byte blobs.
	for _, payload := range [][]byte{[]byte("hello s3 cas"), {}} {
		digest := DigestBytes(payload)
		if _, err := store.GetBlob(ctx, NamespaceBlobs, digest); !errors.Is(err, ErrNotFound) {
			t.Fatalf("GetBlob before put err = %v, want ErrNotFound", err)
		}
		if _, err := store.HeadBlob(ctx, NamespaceBlobs, digest); !errors.Is(err, ErrNotFound) {
			t.Fatalf("HeadBlob before put err = %v, want ErrNotFound", err)
		}

		info, err := PutBytes(ctx, store, NamespaceBlobs, payload)
		if err != nil {
			t.Fatalf("PutBytes(%q): %v", payload, err)
		}
		if info.Digest != digest || info.Size != int64(len(payload)) {
			t.Fatalf("BlobInfo = %+v", info)
		}

		head, err := store.HeadBlob(ctx, NamespaceBlobs, digest)
		if err != nil || head != info {
			t.Fatalf("HeadBlob = (%+v, %v), want %+v", head, err, info)
		}

		got, err := store.GetBlob(ctx, NamespaceBlobs, digest)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("GetBlob = (%q, %v), want %q", got, err, payload)
		}
	}

	// Verify server-side bit-flip corruption is caught by GetBlob.
	payload := []byte("integrity-check")
	info, err := PutBytes(ctx, store, NamespaceBlobs, payload)
	if err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	fake.corruptKey = fake.lastHost + fake.lastPath
	fake.mu.Unlock()
	if _, err := store.GetBlob(ctx, NamespaceBlobs, info.Digest); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("corrupted S3 GetBlob err = %v, want ErrDigestMismatch", err)
	}

	// Verify DeleteBlob idempotency.
	if err := store.DeleteBlob(ctx, NamespaceBlobs, info.Digest); err != nil {
		t.Fatalf("DeleteBlob: %v", err)
	}
	if err := store.DeleteBlob(ctx, NamespaceBlobs, info.Digest); err != nil {
		t.Fatalf("idempotent DeleteBlob: %v", err)
	}
	if _, err := store.GetBlob(ctx, NamespaceBlobs, info.Digest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetBlob after delete err = %v, want ErrNotFound", err)
	}

	// Verify MaxBlobBytes enforcement before upload.
	if _, err := PutBytes(ctx, store, NamespaceBlobs, bytes.Repeat([]byte("z"), 33)); !errors.Is(err, ErrBlobTooLarge) {
		t.Fatalf("oversized S3 PutBytes err = %v, want ErrBlobTooLarge", err)
	}
}

type rewriteHostTransport struct {
	target *url.URL
	base   http.RoundTripper
}

func (rt *rewriteHostTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	// Preserve original signed Host header while routing TCP connection to httptest server.
	clone.Host = req.Host
	clone.URL.Scheme = rt.target.Scheme
	clone.URL.Host = rt.target.Host
	return rt.base.RoundTrip(clone)
}

func TestS3StoreVirtualHostedAndOpenDSN(t *testing.T) {
	ctx := context.Background()
	fake, srv := newFakeS3Server("vh-ak", "vh-sk", "", "us-east-1")
	defer srv.Close()

	targetURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &rewriteHostTransport{target: targetURL, base: srv.Client().Transport},
	}

	env := map[string]string{
		"KNOTE_S3_ACCESS_KEY_ID":     "vh-ak",
		"KNOTE_S3_SECRET_ACCESS_KEY": "vh-sk",
		"KNOTE_S3_REGION":            "us-east-1",
	}
	dsn := "s3://acme-knote/tenant-a?endpoint=https://oss-cn-hangzhou.aliyuncs.com&path_style=false"
	store, err := Open(
		dsn,
		WithHTTPClient(client),
		WithEnvLookup(func(k string) (string, bool) { v, ok := env[k]; return v, ok }),
	)
	if err != nil {
		t.Fatalf("Open(s3:// virtual-hosted): %v", err)
	}

	info, err := PutBytes(ctx, store, NamespaceBlobs, []byte("virtual-hosted-ok"))
	if err != nil {
		t.Fatalf("PutBytes virtual-hosted: %v", err)
	}
	fake.mu.Lock()
	gotHost := fake.lastHost
	gotPath := fake.lastPath
	fake.mu.Unlock()
	if gotHost != "acme-knote.oss-cn-hangzhou.aliyuncs.com" {
		t.Fatalf("virtual-hosted Host = %q, want acme-knote.oss-cn-hangzhou.aliyuncs.com", gotHost)
	}
	if !strings.HasPrefix(gotPath, "/tenant-a/blobs/sha256/") {
		t.Fatalf("virtual-hosted Path = %q, want /tenant-a/blobs/sha256/...", gotPath)
	}

	got, err := store.GetBlob(ctx, NamespaceBlobs, info.Digest)
	if err != nil || string(got) != "virtual-hosted-ok" {
		t.Fatalf("GetBlob virtual-hosted = (%q, %v)", got, err)
	}

	// Open with IP endpoint defaults to path-style automatically.
	ipDSN := fmt.Sprintf("s3://local-bucket/prefix?endpoint=%s&region=us-east-1", url.QueryEscape(srv.URL))
	ipStore, err := Open(
		ipDSN,
		WithHTTPClient(srv.Client()),
		WithS3Credentials("vh-ak", "vh-sk", ""),
	)
	if err != nil {
		t.Fatalf("Open(s3:// IP endpoint): %v", err)
	}
	if _, err := PutBytes(ctx, ipStore, NamespaceBlobs, []byte("ip-path-style")); err != nil {
		t.Fatalf("PutBytes IP path-style: %v", err)
	}

	// Virtual-hosted explicitly forced against IP endpoint must fail closed.
	if _, err := NewS3Store(S3Config{
		Endpoint:        "http://127.0.0.1:9000",
		Bucket:          "local-bucket",
		AccessKeyID:     "ak",
		SecretAccessKey: "sk",
		UsePathStyle:    false,
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("virtual-hosted IP endpoint err = %v, want ErrInvalidConfig", err)
	}
}

func TestS3StoreWalkBlobsPaginatedSigV4(t *testing.T) {
	ctx := context.Background()
	_, srv := newFakeS3Server("walk-ak", "walk-sk", "", "us-east-1")
	defer srv.Close()

	store, err := NewS3Store(S3Config{
		Endpoint:        srv.URL,
		Region:          "us-east-1",
		Bucket:          "knote-bucket",
		Prefix:          "prod/kb1",
		AccessKeyID:     "walk-ak",
		SecretAccessKey: "walk-sk",
		UsePathStyle:    true,
		HTTPClient:      srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	b1, err := PutBytes(ctx, store, NamespaceBlobs, []byte("s3-blob-alpha"))
	if err != nil {
		t.Fatal(err)
	}
	b2, err := PutBytes(ctx, store, NamespaceBlobs, []byte("s3-blob-beta-2"))
	if err != nil {
		t.Fatal(err)
	}
	b3, err := PutBytes(ctx, store, NamespaceBlobs, []byte("s3-blob-gamma-333"))
	if err != nil {
		t.Fatal(err)
	}

	seen := make(map[string]BlobInfo)
	if err := store.WalkBlobs(ctx, NamespaceBlobs, func(info BlobInfo) error {
		seen[string(info.Digest)] = info
		return nil
	}); err != nil {
		t.Fatalf("S3 WalkBlobs: %v", err)
	}
	if len(seen) != 3 {
		t.Fatalf("S3 WalkBlobs count = %d, want 3: %+v", len(seen), seen)
	}
	for _, want := range []BlobInfo{b1, b2, b3} {
		got, ok := seen[string(want.Digest)]
		if !ok || got.Size != want.Size || got.LastModified.IsZero() {
			t.Fatalf("S3 WalkBlobs mismatch for %s: got=%+v ok=%v", want.Digest, got, ok)
		}
	}
}
