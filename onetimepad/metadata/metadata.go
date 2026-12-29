package metadata

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"

	"github.com/adelos-labs/one-and-done/keymanagement"
	"github.com/adelos-labs/one-and-done/onetimepad/mac"
	"github.com/adelos-labs/one-and-done/onetimepad/message"
)

// formatVersion is the on-wire envelope and MAC-input format version. It is
// checked before cryptographic operations so incompatible formats fail clearly.
const formatVersion = 2

type envelope struct {
	Version int    `json:"v"`
	Message string `json:"m"`
	KeyID   string `json:"k_id"`
	KeyLen  int    `json:"k_len"`
	Tag     string `json:"tag"`
}

// macInput builds the canonical, self-delimiting byte sequence authenticated
// by the MAC:
//
//	version (1 byte) || keyIDLen (8-byte BE) || keyID || keyLen (8-byte BE) || ciphertextLen (8-byte BE) || ciphertext
func macInput(keyID string, keyLen int, ciphertext []byte) []byte {
	idBytes := []byte(keyID)

	// 1 + 8 + len(idBytes) + 8 + 8 + len(ciphertext)
	out := make([]byte, 0, 25+len(idBytes)+len(ciphertext))

	out = append(out, formatVersion)

	out = binary.BigEndian.AppendUint64(out, uint64(len(idBytes)))
	out = append(out, idBytes...)

	out = binary.BigEndian.AppendUint64(out, uint64(keyLen))

	out = binary.BigEndian.AppendUint64(out, uint64(len(ciphertext)))
	out = append(out, ciphertext...)

	return out
}

// Encipher encrypts plaintext and returns a base64-encoded JSON envelope
// containing the ciphertext, key ID, key file length (for ordering), and
// a Wegman-Carter MAC tag over the ciphertext and metadata.
// Consumes len(plaintext) + mac.KeySize bytes from the key file.
func Encipher(keyFile, keyID string, plaintext []byte) (string, int, error) {
	// Fail clearly — and without creating a lock sidecar — if the key file is
	// absent or unreadable.
	if _, err := os.Stat(keyFile); err != nil {
		return "", 0, fmt.Errorf("error reading key file %s: %w", keyFile, err)
	}

	// Hold an exclusive lock for the whole operation so a concurrent encipher
	// can never read the same key bytes and reuse one-time key material.
	lock, err := keymanagement.LockKey(keyFile)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = lock.Unlock() }()

	// Re-stat under the lock so keyLen reflects the file we actually consume.
	info, err := os.Stat(keyFile)
	if err != nil {
		return "", 0, fmt.Errorf("error reading key file %s: %w", keyFile, err)
	}
	keyLen := int(info.Size())

	totalKeyNeeded := len(plaintext) + mac.KeySize
	key, remaining, err := keymanagement.ConsumeKey(keyFile, totalKeyNeeded)
	if err != nil {
		return "", 0, err
	}
	defer clear(key)

	// Keep the MAC key at a fixed offset, independent of message length. The
	// remaining key bytes are the one-time pad for this message.
	macKey := key[:mac.KeySize]
	encKey := key[mac.KeySize:]

	ciphertext, err := message.Encipher(plaintext, encKey)
	if err != nil {
		return "", 0, err
	}

	tag, err := mac.Tag(macKey, macInput(keyID, keyLen, ciphertext))
	if err != nil {
		return "", 0, err
	}

	env := envelope{
		Version: formatVersion,
		Message: base64.StdEncoding.EncodeToString(ciphertext),
		KeyID:   keyID,
		KeyLen:  keyLen,
		Tag:     base64.StdEncoding.EncodeToString(tag),
	}

	jsonBytes, err := json.Marshal(env)
	if err != nil {
		return "", 0, fmt.Errorf("error encoding envelope: %w", err)
	}

	return base64.StdEncoding.EncodeToString(jsonBytes), remaining, nil
}

// Decipher decodes a base64-encoded JSON envelope and decrypts the message.
// expectedKeyID is the key ID the caller expects; if the envelope's key ID
// does not match, decryption is refused before any key material is consumed.
// The MAC tag is verified by reading (not consuming) key material first;
// key bytes are only consumed after authentication succeeds.
func Decipher(keyFile, expectedKeyID, encoded string) (plaintext []byte, remaining int, err error) {
	jsonBytes, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid envelope encoding: %w", err)
	}

	var env envelope
	if err := json.Unmarshal(jsonBytes, &env); err != nil {
		return nil, 0, fmt.Errorf("invalid envelope format: %w", err)
	}

	if env.Version != formatVersion {
		return nil, 0, fmt.Errorf(
			"unsupported envelope version: got %d, expected %d",
			env.Version, formatVersion,
		)
	}

	if env.KeyID != expectedKeyID {
		return nil, 0, fmt.Errorf(
			"key ID mismatch: message has %q but expected %q",
			env.KeyID, expectedKeyID,
		)
	}

	ciphertext, err := base64.StdEncoding.DecodeString(env.Message)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid ciphertext encoding: %w", err)
	}

	tag, err := base64.StdEncoding.DecodeString(env.Tag)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid tag encoding: %w", err)
	}

	// Fail clearly — and without creating a lock sidecar — if the key file is
	// absent or unreadable.
	if _, err := os.Stat(keyFile); err != nil {
		return nil, 0, fmt.Errorf("error reading key file %s: %w", keyFile, err)
	}

	// Lock before touching the key file and hold it across the peek-verify-
	// then-consume so no concurrent operation can read the same key bytes.
	lock, err := keymanagement.LockKey(keyFile)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = lock.Unlock() }()

	// Re-stat under the lock so currentLen reflects the file we will consume.
	info, err := os.Stat(keyFile)
	if err != nil {
		return nil, 0, fmt.Errorf("error reading key file %s: %w", keyFile, err)
	}
	currentLen := int(info.Size())

	if currentLen != env.KeyLen {
		return nil, 0, fmt.Errorf(
			"key length mismatch: message expects %d bytes but key file has %d bytes (messages may be out of order)",
			env.KeyLen, currentLen,
		)
	}

	// Read key material non-destructively to verify the MAC first.
	totalKeyNeeded := len(ciphertext) + mac.KeySize
	peekKey, err := keymanagement.ReadKey(keyFile, totalKeyNeeded)
	if err != nil {
		return nil, 0, err
	}
	macKey := peekKey[:mac.KeySize]

	ok, err := mac.Verify(macKey, macInput(env.KeyID, env.KeyLen, ciphertext), tag)
	clear(peekKey)
	if err != nil {
		return nil, 0, fmt.Errorf("mac verification error: %w", err)
	}
	if !ok {
		return nil, 0, fmt.Errorf("authentication failed: message may have been tampered with")
	}

	// MAC verified — now consume the key material destructively.
	key, remaining, err := keymanagement.ConsumeKey(keyFile, totalKeyNeeded)
	if err != nil {
		return nil, 0, err
	}
	defer clear(key)

	plaintext, err = message.Decipher(ciphertext, key[mac.KeySize:])
	if err != nil {
		return nil, 0, err
	}

	return plaintext, remaining, nil
}
