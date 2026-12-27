package objectstore

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestLocalStoreRoundTripAndZeroByte(t *testing.T) {
	ctx := context.Background()
	store, err := NewLocalStore(LocalConfig{RootDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewLocalStore: %v", err)
	}

	cases := []struct {
		name string
		ns   Namespace
		data []byte
	}{
		{name: "markdown", ns: NamespaceBlobs, data: []byte("# Payment RFC\n\nSee [[ledger]].\n")},
		{name: "empty", ns: NamespaceBlobs, data: []byte{}},
		{name: "vectors", ns: "vectors/text-embedding-3-small", data: []byte{0x00, 0x01, 0x02, 0xff}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			digest := DigestBytes(tc.data)
			if _, err := store.GetBlob(ctx, tc.ns, digest); !errors.Is(err, ErrNotFound) {
				t.Fatalf("GetBlob before put err = %v, want ErrNotFound", err)
			}
			if _, err := store.HeadBlob(ctx, tc.ns, digest); !errors.Is(err, ErrNotFound) {
				t.Fatalf("HeadBlob before put err = %v, want ErrNotFound", err)
			}

			info, err := PutBytes(ctx, store, tc.ns, tc.data)
			if err != nil {
				t.Fatalf("PutBytes: %v", err)
			}
			if info.Digest != digest || info.Size != int64(len(tc.data)) {
				t.Fatalf("BlobInfo = %+v, want digest=%s size=%d", info, digest, len(tc.data))
			}

			// Idempotent re-put succeeds cleanly.
			info2, err := PutBytes(ctx, store, tc.ns, tc.data)
			if err != nil {
				t.Fatalf("idempotent PutBytes: %v", err)
			}
			if info2 != info {
				t.Fatalf("idempotent info = %+v, want %+v", info2, info)
			}

			head, err := store.HeadBlob(ctx, tc.ns, digest)
			if err != nil {
				t.Fatalf("HeadBlob: %v", err)
			}
			if head.Digest != info.Digest || head.Size != info.Size || head.LastModified.IsZero() {
				t.Fatalf("HeadBlob = %+v, want digest=%s size=%d and non-zero LastModified", head, info.Digest, info.Size)
			}

			got, err := store.GetBlob(ctx, tc.ns, digest)
			if err != nil {
				t.Fatalf("GetBlob: %v", err)
			}
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("GetBlob = %q, want %q", got, tc.data)
			}

			if err := store.DeleteBlob(ctx, tc.ns, digest); err != nil {
				t.Fatalf("DeleteBlob: %v", err)
			}
			// Idempotent delete succeeds.
			if err := store.DeleteBlob(ctx, tc.ns, digest); err != nil {
				t.Fatalf("idempotent DeleteBlob: %v", err)
			}
			if _, err := store.GetBlob(ctx, tc.ns, digest); !errors.Is(err, ErrNotFound) {
				t.Fatalf("GetBlob after delete err = %v, want ErrNotFound", err)
			}
		})
	}
}

func TestLocalStoreValidationAndTempCleanup(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, err := NewLocalStore(LocalConfig{RootDir: root, MaxBlobBytes: 16})
	if err != nil {
		t.Fatal(err)
	}

	payload := []byte("0123456789")
	digest := DigestBytes(payload)

	// Short reader -> ErrSizeMismatch.
	if _, err := store.PutBlob(ctx, NamespaceBlobs, digest, bytes.NewReader(payload[:5]), int64(len(payload))); !errors.Is(err, ErrSizeMismatch) {
		t.Fatalf("short stream err = %v, want ErrSizeMismatch", err)
	}
	// Overlong reader -> ErrSizeMismatch.
	if _, err := store.PutBlob(ctx, NamespaceBlobs, digest, bytes.NewReader(append(payload, '!')), int64(len(payload))); !errors.Is(err, ErrSizeMismatch) {
		t.Fatalf("overlong stream err = %v, want ErrSizeMismatch", err)
	}
	// Zero declared size with non-empty reader -> ErrSizeMismatch.
	if _, err := store.PutBlob(ctx, NamespaceBlobs, DigestBytes(nil), bytes.NewReader([]byte("x")), 0); !errors.Is(err, ErrSizeMismatch) {
		t.Fatalf("zero size non-empty stream err = %v, want ErrSizeMismatch", err)
	}
	// Digest mismatch -> ErrDigestMismatch.
	wrongDigest := DigestBytes([]byte("different!"))
	if _, err := store.PutBlob(ctx, NamespaceBlobs, wrongDigest, bytes.NewReader(payload), int64(len(payload))); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("digest mismatch err = %v, want ErrDigestMismatch", err)
	}
	// Exceeds MaxBlobBytes -> ErrBlobTooLarge.
	big := bytes.Repeat([]byte("a"), 17)
	if _, err := PutBytes(ctx, store, NamespaceBlobs, big); !errors.Is(err, ErrBlobTooLarge) {
		t.Fatalf("oversized blob err = %v, want ErrBlobTooLarge", err)
	}

	// Verify no temp files or stray files were left behind in any shard dir.
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() {
			t.Errorf("unexpected leftover file after failed writes: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// On-disk bit-flip corruption is caught by GetBlob and SliceVerifiedBlob.
	if _, err := PutBytes(ctx, store, NamespaceBlobs, payload); err != nil {
		t.Fatal(err)
	}
	_, _, blobPath, err := store.blobComponents(NamespaceBlobs, digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blobPath, []byte("corrupted!"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetBlob(ctx, NamespaceBlobs, digest); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("tampered GetBlob err = %v, want ErrDigestMismatch", err)
	}
	if _, err := SliceVerifiedBlob(ctx, store, NamespaceBlobs, digest, 0, 4); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("tampered SliceVerifiedBlob err = %v, want ErrDigestMismatch", err)
	}
	// Re-putting valid bytes self-heals the corrupted on-disk file.
	if _, err := PutBytes(ctx, store, NamespaceBlobs, payload); err != nil {
		t.Fatalf("self-healing PutBytes over corrupted blob: %v", err)
	}
	repaired, err := store.GetBlob(ctx, NamespaceBlobs, digest)
	if err != nil || !bytes.Equal(repaired, payload) {
		t.Fatalf("GetBlob after self-heal = (%q, %v), want %q", repaired, err, payload)
	}
}

func TestLocalStoreSymlinkDefense(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	realRoot := filepath.Join(tmp, "real")
	if err := os.MkdirAll(realRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	linkRoot := filepath.Join(tmp, "link")
	if err := os.Symlink(realRoot, linkRoot); err != nil {
		t.Fatalf("symlink root: %v", err)
	}
	if _, err := NewLocalStore(LocalConfig{RootDir: linkRoot}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("symlink root err = %v, want ErrInvalidConfig", err)
	}

	store, err := NewLocalStore(LocalConfig{RootDir: realRoot})
	if err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(tmp, "secret.txt")
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := DigestBytes([]byte("secret"))
	_, shardDir, blobPath, err := store.blobComponents(NamespaceBlobs, digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(shardDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, blobPath); err != nil {
		t.Fatalf("symlink blob: %v", err)
	}

	if _, err := store.GetBlob(ctx, NamespaceBlobs, digest); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("symlink GetBlob err = %v, want non-ErrNotFound rejection", err)
	}
	if _, err := store.HeadBlob(ctx, NamespaceBlobs, digest); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("symlink HeadBlob err = %v, want non-ErrNotFound rejection", err)
	}
	if _, err := PutBytes(ctx, store, NamespaceBlobs, []byte("secret")); err == nil {
		t.Fatal("symlink PutBlob unexpectedly succeeded")
	}
	if err := store.DeleteBlob(ctx, NamespaceBlobs, digest); err == nil {
		t.Fatal("symlink DeleteBlob unexpectedly succeeded")
	}
}

func TestLocalStoreConcurrentPutAndGet(t *testing.T) {
	ctx := context.Background()
	store, err := NewLocalStore(LocalConfig{RootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("concurrent-cas-payload-"), 128)
	digest := DigestBytes(payload)

	const workers = 32
	var wg sync.WaitGroup
	errs := make(chan error, workers*2)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := PutBytes(ctx, store, NamespaceBlobs, payload); err != nil {
				errs <- err
				return
			}
			got, err := store.GetBlob(ctx, NamespaceBlobs, digest)
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, payload) {
				errs <- errors.New("payload mismatch under concurrency")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent worker failed: %v", err)
	}
}

func TestOpenLocalDSNs(t *testing.T) {
	ctx := context.Background()
	dir1 := filepath.Join(t.TempDir(), "plain")
	s1, err := Open(dir1)
	if err != nil {
		t.Fatalf("Open(plain dir): %v", err)
	}
	info, err := PutBytes(ctx, s1, NamespaceBlobs, []byte("plain-ok"))
	if err != nil {
		t.Fatalf("PutBytes plain: %v", err)
	}
	got, err := s1.GetBlob(ctx, NamespaceBlobs, info.Digest)
	if err != nil || string(got) != "plain-ok" {
		t.Fatalf("GetBlob plain = (%q, %v)", got, err)
	}

	dir2 := filepath.Join(t.TempDir(), "uri")
	s2, err := Open("file://" + dir2)
	if err != nil {
		t.Fatalf("Open(file://): %v", err)
	}
	info2, err := PutBytes(ctx, s2, NamespaceBlobs, []byte("uri-ok"))
	if err != nil {
		t.Fatalf("PutBytes uri: %v", err)
	}
	got2, err := s2.GetBlob(ctx, NamespaceBlobs, info2.Digest)
	if err != nil || string(got2) != "uri-ok" {
		t.Fatalf("GetBlob uri = (%q, %v)", got2, err)
	}

	if _, err := Open("gcs://bucket"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("unsupported scheme err = %v, want ErrInvalidConfig", err)
	}
}

func TestLocalStoreWalkBlobsSortedAndSkipsTempFiles(t *testing.T) {
	ctx := context.Background()
	rootDir := t.TempDir()
	store, err := NewLocalStore(LocalConfig{RootDir: rootDir})
	if err != nil {
		t.Fatal(err)
	}
	info1, err := PutBytes(ctx, store, NamespaceBlobs, []byte("blob-one"))
	if err != nil {
		t.Fatal(err)
	}
	info2, err := PutBytes(ctx, store, NamespaceBlobs, []byte("blob-two-longer"))
	if err != nil {
		t.Fatal(err)
	}
	// Plant an in-flight temp file inside shard directory; WalkBlobs must skip it.
	hex1, _ := ParseDigestHex(info1.Digest)
	tmpFile := filepath.Join(rootDir, "blobs", "sha256", hex1[:2], ".cas-inflight.tmp")
	if err := os.WriteFile(tmpFile, []byte("partial"), 0o640); err != nil {
		t.Fatal(err)
	}

	var walked []BlobInfo
	if err := store.WalkBlobs(ctx, NamespaceBlobs, func(info BlobInfo) error {
		walked = append(walked, info)
		return nil
	}); err != nil {
		t.Fatalf("WalkBlobs: %v", err)
	}
	if len(walked) != 2 {
		t.Fatalf("WalkBlobs count = %d, want 2: %+v", len(walked), walked)
	}
	if walked[0].Digest >= walked[1].Digest {
		t.Fatalf("WalkBlobs not sorted: %+v", walked)
	}
	for _, b := range walked {
		if b.LastModified.IsZero() || b.Size <= 0 {
			t.Fatalf("WalkBlobs missing size/LastModified: %+v", b)
		}
		if b.Digest != info1.Digest && b.Digest != info2.Digest {
			t.Fatalf("unexpected blob %+v", b)
		}
	}
}
