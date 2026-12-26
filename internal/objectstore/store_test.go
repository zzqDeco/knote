package objectstore

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/zzqDeco/knote/internal/protocol"
)

func TestDigestAndParseDigestHex(t *testing.T) {
	d := DigestBytes([]byte("hello knote"))
	hexPart, err := ParseDigestHex(d)
	if err != nil {
		t.Fatalf("ParseDigestHex(%q): %v", d, err)
	}
	if len(hexPart) != 64 {
		t.Fatalf("hex len = %d, want 64", len(hexPart))
	}
	if string(d) != "sha256:"+hexPart {
		t.Fatalf("digest mismatch: %q vs sha256:%s", d, hexPart)
	}

	invalid := []protocol.ContentDigest{
		"",
		"sha256:",
		protocol.ContentDigest("md5:" + hexPart),
		protocol.ContentDigest("sha256:" + strings.ToUpper(hexPart)),
		protocol.ContentDigest("sha256:" + hexPart[:63]),
		protocol.ContentDigest("sha256:" + hexPart + "0"),
		protocol.ContentDigest("sha256:" + strings.Repeat("g", 64)),
		protocol.ContentDigest(" sha256:" + hexPart),
	}
	for _, bad := range invalid {
		if _, err := ParseDigestHex(bad); !errors.Is(err, ErrInvalidDigest) {
			t.Errorf("ParseDigestHex(%q) err = %v, want ErrInvalidDigest", bad, err)
		}
	}
}

func TestNamespaceValidate(t *testing.T) {
	valid := []Namespace{
		NamespaceBlobs,
		NamespaceVectors,
		"vectors/text-embedding-3-small",
		"v1_chunks/a0",
		"a",
	}
	for _, ns := range valid {
		if err := ns.Validate(); err != nil {
			t.Errorf("Namespace(%q).Validate() unexpected err: %v", ns, err)
		}
	}

	invalid := []Namespace{
		"",
		"/blobs",
		"blobs/",
		"blobs//nested",
		"blobs/../etc",
		"blobs/./x",
		"Blobs",
		"blobs space",
		"blobs\\win",
		"-blobs",
		"blobs-",
		Namespace(strings.Repeat("a", 65)),
	}
	for _, ns := range invalid {
		if err := ns.Validate(); !errors.Is(err, ErrInvalidNamespace) {
			t.Errorf("Namespace(%q).Validate() err = %v, want ErrInvalidNamespace", ns, err)
		}
	}
}

func TestObjectKey(t *testing.T) {
	d := DigestBytes([]byte("deterministic"))
	hexPart, err := ParseDigestHex(d)
	if err != nil {
		t.Fatal(err)
	}

	key, err := ObjectKey("", NamespaceBlobs, d)
	if err != nil {
		t.Fatalf("ObjectKey empty prefix: %v", err)
	}
	want := "blobs/sha256/" + hexPart[:2] + "/" + hexPart
	if key != want {
		t.Fatalf("ObjectKey = %q, want %q", key, want)
	}

	prefixed, err := ObjectKey("/knote/prod/", NamespaceVectors, d)
	if err != nil {
		t.Fatalf("ObjectKey with prefix: %v", err)
	}
	wantPrefixed := "knote/prod/vectors/sha256/" + hexPart[:2] + "/" + hexPart
	if prefixed != wantPrefixed {
		t.Fatalf("ObjectKey = %q, want %q", prefixed, wantPrefixed)
	}

	for _, badPrefix := range []string{"../escape", "a//b", `a\b`, "a b", "a/./b"} {
		if _, err := ObjectKey(badPrefix, NamespaceBlobs, d); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("ObjectKey(%q) err = %v, want ErrInvalidConfig", badPrefix, err)
		}
	}
}

func TestSliceVerifiedBlob(t *testing.T) {
	store, err := NewLocalStore(LocalConfig{RootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	payload := []byte("0123456789abcdef")
	info, err := PutBytes(ctx, store, NamespaceBlobs, payload)
	if err != nil {
		t.Fatalf("PutBytes: %v", err)
	}

	slice, err := SliceVerifiedBlob(ctx, store, NamespaceBlobs, info.Digest, 4, 6)
	if err != nil {
		t.Fatalf("SliceVerifiedBlob: %v", err)
	}
	if !bytes.Equal(slice, []byte("456789")) {
		t.Fatalf("slice = %q, want 456789", slice)
	}

	emptySlice, err := SliceVerifiedBlob(ctx, store, NamespaceBlobs, info.Digest, int64(len(payload)), 0)
	if err != nil {
		t.Fatalf("zero-length end slice: %v", err)
	}
	if len(emptySlice) != 0 {
		t.Fatalf("len(emptySlice) = %d, want 0", len(emptySlice))
	}

	for _, tc := range [][2]int64{{-1, 1}, {0, -1}, {17, 0}, {12, 5}} {
		if _, err := SliceVerifiedBlob(ctx, store, NamespaceBlobs, info.Digest, tc[0], tc[1]); !errors.Is(err, ErrInvalidRange) {
			t.Errorf("SliceVerifiedBlob(%d, %d) err = %v, want ErrInvalidRange", tc[0], tc[1], err)
		}
	}
}
