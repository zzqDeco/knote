package objectstore

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	sigV4Algorithm    = "AWS4-HMAC-SHA256"
	sigV4ServiceS3    = "s3"
	sigV4Terminator   = "aws4_request"
	sigV4TimeFormat   = "20060102T150405Z"
	sigV4DateFormat   = "20060102"
	emptyPayloadSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

type s3Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

// signS3Request applies AWS Signature Version 4 headers and Authorization to
// req for the "s3" service using the provided UTC timestamp and SHA-256 hex
// payload digest.
func signS3Request(req *http.Request, creds s3Credentials, region string, now time.Time, payloadHashHex string) error {
	if req == nil || req.URL == nil {
		return fmt.Errorf("%w: request or URL is nil", ErrInvalidConfig)
	}
	if creds.AccessKeyID == "" || creds.SecretAccessKey == "" {
		return fmt.Errorf("%w: S3 credentials are required", ErrInvalidConfig)
	}
	if region == "" {
		return fmt.Errorf("%w: S3 region is required", ErrInvalidConfig)
	}
	if payloadHashHex == "" {
		payloadHashHex = emptyPayloadSHA256
	}

	utcNow := now.UTC()
	amzDate := utcNow.Format(sigV4TimeFormat)
	dateStamp := utcNow.Format(sigV4DateFormat)

	host := req.Host
	if host == "" {
		host = req.URL.Host
		req.Host = host
	}
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHashHex)
	if creds.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", creds.SessionToken)
	}

	canonicalHeaders, signedHeaders := buildCanonicalHeaders(host, req.Header)
	canonicalURI := encodeS3CanonicalURI(req.URL.Path)
	canonicalQuery := buildCanonicalQuery(req.URL.Query())

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHashHex,
	}, "\n")

	crSum := sha256.Sum256([]byte(canonicalRequest))
	scope := strings.Join([]string{dateStamp, region, sigV4ServiceS3, sigV4Terminator}, "/")
	stringToSign := strings.Join([]string{
		sigV4Algorithm,
		amzDate,
		scope,
		hex.EncodeToString(crSum[:]),
	}, "\n")

	signingKey := deriveSigV4SigningKey(creds.SecretAccessKey, dateStamp, region, sigV4ServiceS3)
	signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))

	authHeader := fmt.Sprintf(
		"%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		sigV4Algorithm,
		creds.AccessKeyID,
		scope,
		signedHeaders,
		signature,
	)
	req.Header.Set("Authorization", authHeader)
	return nil
}

func buildCanonicalHeaders(host string, headers http.Header) (string, string) {
	selected := map[string][]string{
		"host": {normalizeHeaderValue(host)},
	}
	for k, vals := range headers {
		lower := strings.ToLower(k)
		if !shouldSignHeader(lower) {
			continue
		}
		norm := make([]string, 0, len(vals))
		for _, v := range vals {
			norm = append(norm, normalizeHeaderValue(v))
		}
		selected[lower] = append(selected[lower], norm...)
	}

	names := make([]string, 0, len(selected))
	for k := range selected {
		names = append(names, k)
	}
	sort.Strings(names)

	var canonical strings.Builder
	for _, name := range names {
		canonical.WriteString(name)
		canonical.WriteByte(':')
		canonical.WriteString(strings.Join(selected[name], ","))
		canonical.WriteByte('\n')
	}
	return canonical.String(), strings.Join(names, ";")
}

func shouldSignHeader(lower string) bool {
	if strings.HasPrefix(lower, "x-amz-") {
		return true
	}
	return lower == "content-type"
}

func normalizeHeaderValue(v string) string {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	inSpace := false
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c == ' ' || c == '\t' {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		inSpace = false
		b.WriteByte(c)
	}
	return b.String()
}

func encodeS3CanonicalURI(rawPath string) string {
	if rawPath == "" {
		return "/"
	}
	segments := strings.Split(rawPath, "/")
	for i, seg := range segments {
		segments[i] = rfc3986Escape(seg)
	}
	encoded := strings.Join(segments, "/")
	if !strings.HasPrefix(encoded, "/") {
		return "/" + encoded
	}
	return encoded
}

func buildCanonicalQuery(values url.Values) string {
	if len(values) == 0 {
		return ""
	}
	type kv struct {
		k string
		v string
	}
	pairs := make([]kv, 0, len(values))
	for k, vals := range values {
		ek := rfc3986Escape(k)
		if len(vals) == 0 {
			pairs = append(pairs, kv{k: ek, v: ""})
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, kv{k: ek, v: rfc3986Escape(v)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.k + "=" + p.v
	}
	return strings.Join(parts, "&")
}

func rfc3986Escape(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isUnreservedRFC3986(c) {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0F])
		}
	}
	return b.String()
}

func isUnreservedRFC3986(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '_' || c == '.' || c == '~'
}

func deriveSigV4SigningKey(secretKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, sigV4Terminator)
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}
