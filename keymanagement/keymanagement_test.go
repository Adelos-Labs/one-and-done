package keymanagement

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type shortWriter struct {
	n int
}

func (w shortWriter) Write(p []byte) (int, error) {
	if w.n > len(p) {
		return len(p), nil
	}
	return w.n, nil
}

func TestGenKey_Length(t *testing.T) {
	for _, length := range []int{1, 16, 256, 1024} {
		key, err := GenKey(length)
		if err != nil {
			t.Fatalf("GenKey(%d): %v", length, err)
		}
		if len(key) != length {
			t.Errorf("GenKey(%d) returned %d bytes", length, len(key))
		}
	}
}

func TestGenKey_NonPositiveLength(t *testing.T) {
	for _, length := range []int{0, -1} {
		key, err := GenKey(length)
		if err == nil {
			t.Fatalf("GenKey(%d): expected error", length)
		}
		if key != nil {
			t.Fatalf("GenKey(%d): got %x, want nil key on error", length, key)
		}
	}
}

func TestReadKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.key")
	data := []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x00}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	key, err := ReadKey(path, 4)
	if err != nil {
		t.Fatalf("ReadKey: %v", err)
	}
	want := data[:4]
	if !bytes.Equal(key, want) {
		t.Errorf("ReadKey returned %x, want %x", key, want)
	}
}

func TestReadKey_ExactLength(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "exact.key")
	data := []byte{0xCA, 0xFE, 0xBA, 0xBE}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	key, err := ReadKey(path, len(data))
	if err != nil {
		t.Fatalf("ReadKey with exact length: %v", err)
	}
	if !bytes.Equal(key, data) {
		t.Errorf("ReadKey returned %x, want %x", key, data)
	}
}

func TestReadKey_TooShort(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "short.key")
	if err := os.WriteFile(path, []byte{0x01}, 0600); err != nil {
		t.Fatal(err)
	}

	_, err := ReadKey(path, 10)
	if err == nil {
		t.Fatal("expected error for short key file")
	}
}

func TestReadKey_Missing(t *testing.T) {
	_, err := ReadKey("/nonexistent/path/key.bin", 1)
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestReadKey_NegativeLength(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "neg.key")
	if err := os.WriteFile(path, []byte{0x01}, 0600); err != nil {
		t.Fatal(err)
	}

	_, err := ReadKey(path, -1)
	if err == nil {
		t.Fatal("expected error for negative length")
	}
}

func TestReadKey_ReturnsIndependentCopy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "copy.key")
	full := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22}
	if err := os.WriteFile(path, full, 0600); err != nil {
		t.Fatal(err)
	}

	// Read fewer bytes than the file contains.
	got, err := ReadKey(path, 3)
	if err != nil {
		t.Fatalf("ReadKey: %v", err)
	}

	// The returned slice must be an independent allocation, not a subslice
	// of the file buffer. Its capacity should equal the requested length so
	// that clear(got) zeros all key material that was read.
	if cap(got) != 3 {
		t.Errorf("cap(result) = %d, want 3 (should be an independent copy, not a subslice of the file buffer)", cap(got))
	}

	// Clearing the returned slice should leave no residual key material
	// accessible via the same backing array.
	clear(got)
	for i, b := range got[:cap(got)] {
		if b != 0 {
			t.Errorf("byte %d = %02x after clear, want 0x00", i, b)
		}
	}
}

func TestWriteKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "written.key")
	data := []byte{0x10, 0x20, 0x30}

	if err := WriteKey(path, data); err != nil {
		t.Fatalf("WriteKey: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("os.ReadFile: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Errorf("WriteKey wrote %x, want %x", got, data)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("os.Stat: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("WriteKey permissions = %o, want 600", info.Mode().Perm())
	}
}

func TestWriteKey_InvalidPath(t *testing.T) {
	err := WriteKey("/nonexistent/dir/key.bin", []byte{0x01})
	if err == nil {
		t.Fatal("expected error for invalid path")
	}
}

func TestWriteKey_ExistingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "existing.key")
	original := []byte{0xAA, 0xBB, 0xCC}
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}

	err := WriteKey(path, []byte{0x10, 0x20, 0x30})
	if err == nil {
		t.Fatal("expected error when key file already exists")
	}
	if !errors.Is(err, ErrKeyExists) {
		t.Fatalf("WriteKey error = %v, want ErrKeyExists", err)
	}

	got, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatalf("os.ReadFile: %v", readErr)
	}
	if !bytes.Equal(got, original) {
		t.Errorf("existing file contents changed: got %x, want %x", got, original)
	}
}

func TestWriteFull_ShortWrite(t *testing.T) {
	err := writeFull(shortWriter{n: 2}, []byte{0x10, 0x20, 0x30})
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("writeFull error = %v, want io.ErrShortWrite", err)
	}
}

func TestConsumeKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "consume.key")
	data := []byte{0x10, 0x20, 0x30, 0x40, 0x50}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	key, remaining, err := ConsumeKey(path, 3)
	if err != nil {
		t.Fatalf("ConsumeKey: %v", err)
	}
	if !bytes.Equal(key, []byte{0x10, 0x20, 0x30}) {
		t.Errorf("key = %x, want 102030", key)
	}
	if remaining != 2 {
		t.Errorf("remaining = %d, want 2", remaining)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile after consume: %v", err)
	}
	if !bytes.Equal(got, []byte{0x40, 0x50}) {
		t.Errorf("remaining key = %x, want 4050", got)
	}
}

func TestConsumeKey_FullConsumption(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "full.key")
	data := []byte{0xAA, 0xBB, 0xCC}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	key, remaining, err := ConsumeKey(path, 3)
	if err != nil {
		t.Fatalf("ConsumeKey: %v", err)
	}
	if !bytes.Equal(key, data) {
		t.Errorf("key = %x, want %x", key, data)
	}
	if remaining != 0 {
		t.Errorf("remaining = %d, want 0", remaining)
	}

	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("expected key file to be deleted, got err = %v", err)
	}
}

func TestConsumeKey_TooShort(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "short.key")
	if err := os.WriteFile(path, []byte{0x01}, 0600); err != nil {
		t.Fatal(err)
	}

	_, _, err := ConsumeKey(path, 10)
	if err == nil {
		t.Fatal("expected error for short key")
	}

	// Key file should be unchanged.
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(got, []byte{0x01}) {
		t.Errorf("key file was modified: %x", got)
	}
}

func TestConsumeKey_NegativeLength(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "neg.key")
	if err := os.WriteFile(path, []byte{0x01}, 0600); err != nil {
		t.Fatal(err)
	}

	_, _, err := ConsumeKey(path, -1)
	if err == nil {
		t.Fatal("expected error for negative length")
	}
}

// TestSecureRewrite_ClearsFullBufferEarly verifies that secureRewrite zeros
// the full in-memory key buffer before any I/O, so that failures during
// file operations don't leave key material live in memory.
func TestSecureRewrite_ClearsFullBufferEarly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rewrite.key")
	original := []byte{0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE}
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}

	// Make a copy that secureRewrite will receive.
	// We retain a reference to observe whether it gets cleared.
	full := make([]byte, len(original))
	copy(full, original)

	// Consume first 2 bytes; secureRewrite should clear full before
	// doing any disk I/O.
	err := secureRewrite(path, full, 2)
	if err != nil {
		t.Fatalf("secureRewrite: %v", err)
	}

	// full should be entirely zeroed.
	for i, b := range full {
		if b != 0 {
			t.Errorf("full[%d] = %02x after secureRewrite, want 0x00", i, b)
		}
	}
}

// TestSecureRewrite_ClearsFullOnOpenFailure verifies that full is zeroed
// even when the file cannot be opened for rewriting.
func TestSecureRewrite_ClearsFullOnOpenFailure(t *testing.T) {
	full := []byte{0xDE, 0xAD, 0xBE, 0xEF}

	// Pass a nonexistent path so OpenFile fails.
	_ = secureRewrite("/nonexistent/path/key.bin", full, 2)

	for i, b := range full {
		if b != 0 {
			t.Errorf("full[%d] = %02x after failed secureRewrite, want 0x00", i, b)
		}
	}
}

func TestConsumeKey_Missing(t *testing.T) {
	_, _, err := ConsumeKey("/nonexistent/path/key.bin", 1)
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestConsumeKey_Sequential(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "seq.key")
	data := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	// First: consume 2 bytes.
	key1, rem1, err := ConsumeKey(path, 2)
	if err != nil {
		t.Fatalf("first ConsumeKey: %v", err)
	}
	if !bytes.Equal(key1, []byte{0x01, 0x02}) {
		t.Errorf("first key = %x, want 0102", key1)
	}
	if rem1 != 4 {
		t.Errorf("first remaining = %d, want 4", rem1)
	}

	// Second: consume 3 bytes.
	key2, rem2, err := ConsumeKey(path, 3)
	if err != nil {
		t.Fatalf("second ConsumeKey: %v", err)
	}
	if !bytes.Equal(key2, []byte{0x03, 0x04, 0x05}) {
		t.Errorf("second key = %x, want 030405", key2)
	}
	if rem2 != 1 {
		t.Errorf("second remaining = %d, want 1", rem2)
	}

	// Third: consume last byte (fully consumed).
	key3, rem3, err := ConsumeKey(path, 1)
	if err != nil {
		t.Fatalf("third ConsumeKey: %v", err)
	}
	if !bytes.Equal(key3, []byte{0x06}) {
		t.Errorf("third key = %x, want 06", key3)
	}
	if rem3 != 0 {
		t.Errorf("third remaining = %d, want 0", rem3)
	}

	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("expected key file to be deleted after full consumption")
	}
}

// TestSecureRewrite_AtomicReplaceLeavesNoTempFiles verifies the post-consume
// file holds exactly the unconsumed tail, keeps 0600 perms, and that the
// temp-file-and-rename mechanism leaves no stray temp file behind.
func TestSecureRewrite_AtomicReplaceLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "atomic.key")
	data := []byte{0x10, 0x20, 0x30, 0x40, 0x50}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	key, remaining, err := ConsumeKey(path, 2)
	if err != nil {
		t.Fatalf("ConsumeKey: %v", err)
	}
	if !bytes.Equal(key, []byte{0x10, 0x20}) {
		t.Errorf("key = %x, want 1020", key)
	}
	if remaining != 3 {
		t.Errorf("remaining = %d, want 3", remaining)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte{0x30, 0x40, 0x50}) {
		t.Errorf("tail = %x, want 304050", got)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("perms = %o, want 600", info.Mode().Perm())
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".otpkey-") {
			t.Errorf("leftover temp file from atomic replace: %s", e.Name())
		}
	}
}

// TestConsumeKey_OriginalIntactOnRewriteFailure verifies the atomicity
// guarantee: if the rewrite fails, the key file is left fully intact rather
// than zeroed or truncated. A read-only directory forces the temp-file
// creation inside secureRewrite to fail.
func TestConsumeKey_OriginalIntactOnRewriteFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root; directory permissions do not prevent writes")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "intact.key")
	data := []byte{0x01, 0x02, 0x03, 0x04, 0x05}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })

	if _, _, err := ConsumeKey(path, 2); err == nil {
		t.Fatal("expected ConsumeKey to fail when the key directory is read-only")
	}

	// Restore access and confirm the original key file still has every byte.
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Errorf("key file modified after failed consume: got %x, want %x", got, data)
	}
}

// TestLockKey_Exclusive verifies LockKey takes an exclusive lock: while held,
// a non-blocking lock attempt on the same sidecar fails, and it succeeds again
// once released.
func TestLockKey_Exclusive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lock.key")
	if err := os.WriteFile(path, []byte{0x01, 0x02, 0x03}, 0600); err != nil {
		t.Fatal(err)
	}

	lk, err := LockKey(path)
	if err != nil {
		t.Fatalf("LockKey: %v", err)
	}

	probe, err := os.OpenFile(path+".lock", os.O_RDWR, 0600)
	if err != nil {
		t.Fatalf("open lock file: %v", err)
	}
	defer probe.Close()

	if err := syscall.Flock(int(probe.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
		_ = syscall.Flock(int(probe.Fd()), syscall.LOCK_UN)
		t.Fatal("acquired lock while it was already held")
	}

	if err := lk.Unlock(); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if err := syscall.Flock(int(probe.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("could not acquire lock after release: %v", err)
	}
	_ = syscall.Flock(int(probe.Fd()), syscall.LOCK_UN)
}

// TestLockKey_TimesOutWhenHeld verifies LockKey gives up with ErrKeyLocked
// rather than blocking forever when the holder never releases the lock.
func TestLockKey_TimesOutWhenHeld(t *testing.T) {
	path := filepath.Join(t.TempDir(), "held.key")
	if err := os.WriteFile(path, []byte{0x01}, 0600); err != nil {
		t.Fatal(err)
	}

	held, err := LockKey(path)
	if err != nil {
		t.Fatalf("LockKey: %v", err)
	}
	defer held.Unlock()

	orig := lockTimeout
	lockTimeout = 200 * time.Millisecond
	t.Cleanup(func() { lockTimeout = orig })

	start := time.Now()
	done := make(chan error, 1)
	go func() {
		lk, err := LockKey(path)
		if err == nil {
			_ = lk.Unlock()
		}
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, ErrKeyLocked) {
			t.Fatalf("LockKey on held lock: got %v, want ErrKeyLocked", err)
		}
		if elapsed := time.Since(start); elapsed < 200*time.Millisecond {
			t.Errorf("gave up after %v, before the 200ms timeout", elapsed)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("LockKey blocked instead of timing out")
	}
}

// TestLockKey_SerializesConcurrentConsume is the core safety check for #1:
// many goroutines each lock, consume one byte, and unlock. With the lock,
// every byte must be consumed exactly once — any duplicate means key reuse,
// any miss means lost key material.
func TestLockKey_SerializesConcurrentConsume(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "race.key")

	const n = 64
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(i)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	seen := make(map[byte]int)

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			lk, err := LockKey(path)
			if err != nil {
				t.Errorf("LockKey: %v", err)
				return
			}
			defer lk.Unlock()

			key, _, err := ConsumeKey(path, 1)
			if err != nil {
				t.Errorf("ConsumeKey: %v", err)
				return
			}
			mu.Lock()
			seen[key[0]]++
			mu.Unlock()
		}()
	}
	wg.Wait()

	if len(seen) != n {
		t.Fatalf("distinct bytes consumed = %d, want %d (key reuse or loss)", len(seen), n)
	}
	for b, c := range seen {
		if c != 1 {
			t.Errorf("byte %d consumed %d times, want exactly 1", b, c)
		}
	}

	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("expected key file removed after full consumption, got %v", err)
	}
}

// stubSyncDir replaces the package-level syncDir for the duration of the test,
// recording every directory it is called with. When fail is non-nil the stub
// returns it instead of delegating to the real implementation.
//
// Safe because no test in this package calls t.Parallel().
func stubSyncDir(t *testing.T, fail error) *[]string {
	t.Helper()

	orig := syncDir
	t.Cleanup(func() { syncDir = orig })

	var calls []string
	syncDir = func(dir string) error {
		calls = append(calls, dir)
		if fail != nil {
			return fail
		}
		return orig(dir)
	}
	return &calls
}

// TestSecureRewrite_FullConsumeSyncsDirectory guards the durability of the
// unlink. Without the directory fsync a crash can resurrect the key file
// holding its full original contents — every byte already spent as one-time pad
// and MAC key — so removal alone is not enough.
func TestSecureRewrite_FullConsumeSyncsDirectory(t *testing.T) {
	// ConsumeKey syncs the real directory; on macOS TempDir is behind a symlink.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "full.key")
	if err := WriteKey(path, []byte{0x01, 0x02}); err != nil {
		t.Fatal(err)
	}

	// Stub after setup so only ConsumeKey's calls are counted.
	calls := stubSyncDir(t, nil)

	_, remaining, err := ConsumeKey(path, 2)
	if err != nil {
		t.Fatalf("ConsumeKey: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("remaining = %d, want 0", remaining)
	}

	if len(*calls) != 1 || (*calls)[0] != dir {
		t.Errorf("unlink not made durable: syncDir calls = %v, want [%s]", *calls, dir)
	}
}

// TestSecureRewrite_PartialConsumeSyncsDirectory guards the durability of the
// rename on the surviving-tail path.
func TestSecureRewrite_PartialConsumeSyncsDirectory(t *testing.T) {
	// ConsumeKey syncs the real directory; on macOS TempDir is behind a symlink.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "partial.key")
	if err := WriteKey(path, []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06}); err != nil {
		t.Fatal(err)
	}

	// Stub after setup so only ConsumeKey's calls are counted.
	calls := stubSyncDir(t, nil)

	_, remaining, err := ConsumeKey(path, 2)
	if err != nil {
		t.Fatalf("ConsumeKey: %v", err)
	}
	if remaining != 4 {
		t.Fatalf("remaining = %d, want 4", remaining)
	}

	if len(*calls) != 1 || (*calls)[0] != dir {
		t.Errorf("rename not made durable: syncDir calls = %v, want [%s]", *calls, dir)
	}
}

// TestConsumeKey_SyncDirFailurePropagates checks that a failed directory flush
// is surfaced rather than swallowed, on both the unlink and the rename path, and
// that no key material is handed out. A silent failure would report a durable
// consume that is not durable; returning the key anyway would let the caller
// use bytes that a crash could resurrect.
func TestConsumeKey_SyncDirFailurePropagates(t *testing.T) {
	sentinel := errors.New("boom")

	tests := []struct {
		name    string
		key     []byte
		consume int
	}{
		{name: "full consumption (unlink path)", key: []byte{0x01, 0x02}, consume: 2},
		{name: "partial consumption (rename path)", key: []byte{0x01, 0x02, 0x03}, consume: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "sync.key")
			if err := WriteKey(path, tt.key); err != nil {
				t.Fatal(err)
			}

			stubSyncDir(t, sentinel)

			key, _, err := ConsumeKey(path, tt.consume)
			if !errors.Is(err, sentinel) {
				t.Errorf("ConsumeKey error = %v, want it to wrap %v", err, sentinel)
			}
			if key != nil {
				t.Errorf("ConsumeKey returned key material %x despite failed flush, want nil", key)
			}
		})
	}
}

// writeLinkedKey writes a key file and links to it with link (os.Symlink or
// os.Link), returning both paths.
func writeLinkedKey(t *testing.T, data []byte, link func(oldname, newname string) error) (realPath, linkPath string) {
	t.Helper()
	dir := t.TempDir()
	realPath = filepath.Join(dir, "real.key")
	linkPath = filepath.Join(dir, "link.key")
	if err := os.WriteFile(realPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := link(realPath, linkPath); err != nil {
		t.Fatal(err)
	}
	return realPath, linkPath
}

// TestConsumeKey_SymlinkConsumesRealFile guards against key reuse: renaming
// over the symlink itself would leave the consumed bytes in the real file.
func TestConsumeKey_SymlinkConsumesRealFile(t *testing.T) {
	realPath, linkPath := writeLinkedKey(t, []byte("abcdef"), os.Symlink)

	if _, _, err := ConsumeKey(linkPath, 4); err != nil {
		t.Fatalf("ConsumeKey: %v", err)
	}

	got, err := os.ReadFile(realPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "ef" {
		t.Errorf("real key file = %q, want %q", got, "ef")
	}
	info, err := os.Lstat(linkPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&fs.ModeSymlink == 0 {
		t.Error("symlink was replaced by a regular file")
	}
}

func TestConsumeKey_SymlinkFullConsumptionRemovesRealFile(t *testing.T) {
	realPath, linkPath := writeLinkedKey(t, []byte("abcdef"), os.Symlink)

	if _, _, err := ConsumeKey(linkPath, 6); err != nil {
		t.Fatalf("ConsumeKey: %v", err)
	}

	if _, err := os.Stat(realPath); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("spent key file still exists (stat err = %v)", err)
	}
}

// TestConsumeKey_RefusesHardLinkedKey: replacing one name of a hard-linked
// file leaves the consumed bytes readable under the other name.
func TestConsumeKey_RefusesHardLinkedKey(t *testing.T) {
	realPath, linkPath := writeLinkedKey(t, []byte("abcdef"), os.Link)

	for _, path := range []string{realPath, linkPath} {
		_, _, err := ConsumeKey(path, 4)
		if err == nil {
			t.Fatalf("ConsumeKey(%s): expected error for hard-linked key", filepath.Base(path))
		}
		if !strings.Contains(err.Error(), "hard link") {
			t.Errorf("ConsumeKey(%s): got %v, want a hard link error", filepath.Base(path), err)
		}
	}
}

// TestLockKey_SymlinkSharesLock verifies a key and a symlink to it contend for
// one lock, so they cannot consume the same bytes concurrently.
func TestLockKey_SymlinkSharesLock(t *testing.T) {
	realPath, linkPath := writeLinkedKey(t, []byte("abcdef"), os.Symlink)

	orig := lockTimeout
	lockTimeout = 100 * time.Millisecond
	t.Cleanup(func() { lockTimeout = orig })

	held, err := LockKey(realPath)
	if err != nil {
		t.Fatalf("LockKey(real): %v", err)
	}
	defer func() { _ = held.Unlock() }()

	lk, err := LockKey(linkPath)
	if err == nil {
		_ = lk.Unlock()
		t.Fatal("LockKey(link) succeeded while the real key was locked")
	}
	if !errors.Is(err, ErrKeyLocked) {
		t.Errorf("LockKey(link) = %v, want ErrKeyLocked", err)
	}
}
