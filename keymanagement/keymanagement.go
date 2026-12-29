package keymanagement

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

var ErrKeyExists = errors.New("key file already exists")

func GenKey(length int) ([]byte, error) {
	if length <= 0 {
		return nil, fmt.Errorf("key length must be positive")
	}

	key := make([]byte, length)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

func ReadKey(path string, requiredLength int) ([]byte, error) {
	full, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("error reading %s: %w", path, err)
	}
	if requiredLength < 0 {
		clear(full)
		return nil, fmt.Errorf("length must be non-negative, got %d", requiredLength)
	}
	if len(full) < requiredLength {
		clear(full)
		return nil, fmt.Errorf("key too short: need %d bytes, have %d", requiredLength, len(full))
	}
	out := make([]byte, requiredLength)
	copy(out, full[:requiredLength])
	clear(full)
	return out, nil
}

// resolveKeyPath returns the path of the real key file behind path, following
// symlinks, and refuses a file that has more than one hard link.
//
// Consuming a key renames a new file over its path (see secureRewrite). Renaming
// over a symlink would replace the link and leave the consumed bytes in the real
// file; renaming over one hard link would leave them under the other names.
// Either way a later operation could reuse one-time key material.
func resolveKeyPath(path string) (string, error) {
	realPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("error resolving key file %s: %w", path, err)
	}
	info, err := os.Stat(realPath)
	if err != nil {
		return "", fmt.Errorf("error reading key file %s: %w", path, err)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
		return "", fmt.Errorf(
			"key file %s has more than one hard link: consumed key bytes would remain under its other names",
			path,
		)
	}
	return realPath, nil
}

// ConsumeKey reads length bytes from the front of the key file and atomically
// replaces the file with only the remaining bytes (see secureRewrite). Returns
// the consumed key material and the number of bytes still available. Deletes
// the file when fully consumed. A symlink is followed, so the real key file is
// the one replaced; a key file with several hard links is refused.
//
// ConsumeKey does not lock internally. Callers performing a read-modify-write
// against a key file that may be accessed concurrently MUST hold the lock from
// LockKey for the whole operation, so that the surrounding steps (for example
// Decipher's peek-verify-then-consume) are covered by a single lock. Without
// it, two operations can read the same key bytes and reuse one-time pad and
// MAC key material, breaking confidentiality and authentication.
func ConsumeKey(path string, length int) ([]byte, int, error) {
	path, err := resolveKeyPath(path)
	if err != nil {
		return nil, 0, err
	}

	full, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, fmt.Errorf("error reading %s: %w", path, err)
	}
	if length < 0 {
		clear(full)
		return nil, 0, fmt.Errorf("length must be non-negative, got %d", length)
	}
	if len(full) < length {
		clear(full)
		return nil, 0, fmt.Errorf("key too short: need %d bytes, have %d", length, len(full))
	}

	key := make([]byte, length)
	copy(key, full[:length])

	if err := secureRewrite(path, full, length); err != nil {
		clear(key)
		return nil, 0, err
	}

	return key, len(full) - length, nil
}

// secureRewrite atomically replaces the key file with only its unconsumed
// tail. The surviving tail is written to a temporary file in the same
// directory, flushed to disk, and then renamed over the original. A crash at
// any point leaves the key file either fully intact (the old contents) or
// fully updated (the new tail) — never a torn, zeroed, or truncated file. When
// the key is fully consumed the file is removed instead, and the removal is
// made durable the same way, so a crash can never resurrect a spent key file.
//
// SECURITY NOTE: atomic replacement frees the old data blocks rather than
// overwriting the consumed key bytes in place. On copy-on-write or flash-backed
// filesystems (APFS, ZFS, btrfs, most SSDs) an in-place overwrite would not
// reliably erase the old contents anyway — wear leveling and snapshots can
// retain them — so we prioritise crash-safety over an erase the storage layer
// cannot guarantee. Consumed key material may therefore persist in freed
// blocks until the filesystem reclaims them. To keep used key material from
// lingering on disk, store key files on a full-disk-encrypted or
// encrypted-container volume. In-memory key buffers are still zeroed via clear().
func secureRewrite(path string, full []byte, consumed int) error {
	remaining := len(full) - consumed

	// Copy the unconsumed tail before zeroing the buffer, then clear full so
	// no key material lingers in memory regardless of which path we take.
	tail := make([]byte, remaining)
	copy(tail, full[consumed:])
	clear(full)

	dir := filepath.Dir(path)

	if remaining == 0 {
		clear(tail)
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("error removing consumed key %s: %w", path, err)
		}
		// Flush the directory entry so the unlink survives a crash. Without
		// this the key file can reappear after a power loss holding its full
		// original contents — every byte already used as one-time pad and MAC
		// key — resurrecting spent key material instead of destroying it.
		if err := syncDir(dir); err != nil {
			return fmt.Errorf("error syncing key directory %s: %w", dir, err)
		}
		return nil
	}

	tmp, err := os.CreateTemp(dir, ".otpkey-*")
	if err != nil {
		clear(tail)
		return fmt.Errorf("error creating temp key in %s: %w", dir, err)
	}
	tmpName := tmp.Name()

	// Until the rename commits, any failure must close and remove the temp
	// file and leave the original key file completely untouched.
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0600); err != nil {
		clear(tail)
		return fmt.Errorf("error setting temp key perms %s: %w", tmpName, err)
	}
	if err := writeFull(tmp, tail); err != nil {
		clear(tail)
		return fmt.Errorf("error writing temp key %s: %w", tmpName, err)
	}
	clear(tail)
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("error syncing temp key %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("error closing temp key %s: %w", tmpName, err)
	}

	// Atomic replace: from here the key file is the new tail, durably.
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("error replacing key %s: %w", path, err)
	}
	committed = true

	// Flush the directory entry so the rename survives a crash.
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("error syncing key directory %s: %w", dir, err)
	}
	return nil
}

// syncDir flushes a directory's metadata so a rename or unlink within it is
// durable after a crash.
//
// Indirected through a variable so tests can assert it is invoked on every path
// that mutates the key file. Whether the flush actually survives power loss
// cannot be checked from userspace — but a missing call can be, and that is the
// failure mode this guards against.
var syncDir = func(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func WriteKey(path string, key []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return ErrKeyExists
		}
		return fmt.Errorf("write key %s: %w", path, err)
	}
	defer file.Close()

	if err := writeFull(file, key); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("write key %s: %w", path, err)
	}
	return nil
}

func writeFull(w io.Writer, data []byte) error {
	written, err := w.Write(data)
	if err != nil {
		return err
	}
	if written != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

// ErrKeyLocked is returned by LockKey when another process holds the key's
// lock for longer than lockTimeout.
var ErrKeyLocked = errors.New("key file is locked by another process")

// lockTimeout bounds how long LockKey waits for a held lock. A real
// encipher/decipher holds it for milliseconds, so reaching this means the
// holder is stuck or something else is holding the sidecar.
var lockTimeout = 10 * time.Second

// Lock is an exclusive advisory lock guarding a key file. It is coordinated
// through a sidecar "<path>.lock" file rather than the key file itself, so the
// key file can be atomically replaced during consumption (see secureRewrite)
// without dropping the lock held by concurrent callers.
type Lock struct {
	f *os.File
}

// LockKey acquires an exclusive advisory lock for the key file at path,
// waiting up to lockTimeout for a current holder to release it; past that it
// returns ErrKeyLocked rather than hanging. The caller must hold the lock for
// the entire read-modify-write of the key file — Encipher's consume, or
// Decipher's peek-verify-then-consume — and release it with Unlock. Without
// this lock, concurrent operations against the same key file can read the same
// key bytes twice, reusing one-time pad and MAC key material and breaking
// security.
//
// The lock is taken on the real key file, so a key and a symlink to it share
// one lock.
func LockKey(path string) (*Lock, error) {
	path, err := resolveKeyPath(path)
	if err != nil {
		return nil, err
	}

	lockPath := path + ".lock"
	f, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, fmt.Errorf("error opening key lock %s: %w", lockPath, err)
	}

	// Poll with a non-blocking flock: flock has no native timeout, and a
	// blocking LOCK_EX would hang forever behind a stuck holder.
	const retryInterval = 50 * time.Millisecond
	deadline := time.Now().Add(lockTimeout)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return &Lock{f: f}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			_ = f.Close()
			return nil, fmt.Errorf("error locking key %s: %w", path, err)
		}
		if !time.Now().Before(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("%w: %s (gave up after %s waiting on %s)", ErrKeyLocked, path, lockTimeout, lockPath)
		}
		time.Sleep(retryInterval)
	}
}

// Unlock releases the lock. Closing the lock file descriptor releases the
// underlying flock. Safe to call more than once; later calls are no-ops.
func (l *Lock) Unlock() error {
	if l == nil || l.f == nil {
		return nil
	}
	f := l.f
	l.f = nil
	return f.Close()
}
