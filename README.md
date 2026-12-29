# One-and-Done

A practical [one-time pad](https://en.wikipedia.org/wiki/One-time_pad) implementation providing:

- [Information-theoretic security](https://en.wikipedia.org/wiki/Information-theoretic_security), given truly random key material (see [Security notes](#security-notes))
- A Carter-Wegman Message Authentication Code (MAC) to verify the message hasn't been tampered with or forged without compromising information-theoretic security (you can read on the underlying maths [here](https://eng.libretexts.org/Under_Construction/Book%3A_The_Joy_of_Cryptography_(Rosulek)/13%3A_Authenticated_Encryption_and_AEAD/13.03%3A_Carter-Wegman_MACs))
- Metadata that binds each message to its key file and position, so a message for the wrong key or delivered out of order is rejected before any key material is consumed

## Install

```bash
go install ./cmd/otp
```

Make sure `$(go env GOPATH)/bin` is in your `PATH`.

## Usage

Each party in a conversation needs their own key file, and the other party needs a copy of it. For example, if Alice and Bob want to communicate:

- `alice.key` — Alice uses this to encipher; Bob uses his copy to decipher
- `bob.key` — Bob uses this to encipher; Alice uses her copy to decipher

Both key files must be securely shared in advance (e.g. in person via USB drive).

```bash
# Set up directories for each party
mkdir alice bob

# Generate a key for each direction
otp genkey alice/alice.key 1024
otp genkey bob/bob.key 1024

# Securely share copies (in practice, via USB drive — not over the network)
cp alice/alice.key bob/alice.key
cp bob/bob.key alice/bob.key

# Alice sends a message
otp encipher alice/alice.key "hello bob"
# Bob deciphers it with his copy
otp decipher bob/alice.key <envelope>

# Bob replies
otp encipher bob/bob.key "hi alice"
# Alice deciphers it with her copy
otp decipher alice/bob.key <envelope>

rm -rf alice/ bob/
```

Key bytes are consumed with each operation, and never reused: each message draws fresh
bytes from the front of the key file for both the one-time pad and the one-time MAC.
Envelope format v2 reserves the first 32 bytes of each consumed segment for the MAC key
and uses the following bytes for the pad. V1 envelopes use the old layout and cannot be
deciphered by v2, so both parties need the v2 binary. Decipher any pending v1 envelopes with
the old binary before upgrading: skipping one leaves the two key files out of step, and later
messages will be rejected.

## Security notes

**Key generation uses the operating system's CSPRNG.** `otp genkey` draws key bytes from Go's
`crypto/rand`, a cryptographically secure pseudorandom generator seeded by the OS. It is
extremely strong, but it is still an algorithm: strictly, a pad generated this way is only as
secure as that generator, which makes the guarantee computational rather than
information-theoretic. The information-theoretic guarantee holds only if the key bytes are
truly random.

**Messages must be deciphered in order, and a lost message blocks the ones after it.** Keep
each envelope until the recipient confirms they have deciphered it. If one goes missing,
resend that same envelope: enciphering the message again uses later key bytes, so it will
also be rejected. If the original envelope is gone, switch to a new key. Never trim a key
file to match the length in a "key length mismatch" error: that length comes from an
unverified message, and trusting it can let an attacker forge messages.

**On-disk erasure of used key material is best-effort, not guaranteed.** When key bytes are
consumed, the key file is atomically replaced with only its unconsumed tail (write a temp
file, `fsync`, `rename`, `fsync` the directory) so a crash can never leave a torn or zeroed
key file. Atomic replacement frees the old blocks rather than overwriting them in place —
and on copy-on-write or flash-backed filesystems an in-place overwrite would not reliably
erase them anyway:

- **APFS** (the macOS default), **ZFS**, **btrfs**, and other copy-on-write filesystems write
  new data to new blocks and may retain the old contents in snapshots.
- **SSDs / flash storage** remap writes for wear leveling, so the physical cells holding
  consumed key bytes are not necessarily erased.
- Filesystem or Time Machine **snapshots** can preserve whole prior versions of the key file.

As a result, consumed one-time-pad bytes may persist on disk until the storage layer reclaims
them. This does not weaken a message whose key bytes were destroyed in memory, but it means
an attacker with raw disk/snapshot access might recover not-yet-overwritten key material.
**To keep used key material from lingering, store key files on a full-disk-encrypted volume
or an encrypted container** (FileVault, LUKS, a VeraCrypt volume, etc.) and destroy keys by
discarding that volume's key.

**Concurrency is serialized on a single host.** Operations take an exclusive advisory lock
(a `<key-file>.lock` sidecar) for the whole read-modify-write, so two `otp` processes on the
same machine cannot read the same key bytes and reuse them. The lock does **not** span hosts:
the two parties' key copies must still be advanced in lockstep, and key material must never be
shared or reused across machines. A symlinked key file is resolved to the real file before it
is locked and consumed. A key file with more than one hard link is refused, because its used
bytes would remain under the other names.

**Plaintext on the command line is visible to other local users** (via `ps`) and is saved in
shell history. To avoid both, leave the message out (or pass `-`) and `otp encipher` reads it
from stdin instead: run `otp encipher alice/alice.key` and type the message at the prompt, or
redirect a file with `otp encipher alice/alice.key < message.txt`. Piping from `echo` still
saves the message in shell history.

