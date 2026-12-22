package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"github.com/adelos-labs/one-and-done/cliutil"
	"github.com/adelos-labs/one-and-done/keymanagement"
	"github.com/adelos-labs/one-and-done/onetimepad/metadata"
)

func main() {
	if len(os.Args) < 2 {
		cliutil.PrintHelp()
		return
	}

	switch os.Args[1] {
	case "help", "-h", "--help":
		cliutil.PrintHelp()
	case "encipher":
		cliutil.RequireMinArgs(os.Args, 3, "missing arguments for encipher\n\n"+cliutil.HelpText())
		encipher(os.Args[2], os.Args[3:])
	case "decipher":
		cliutil.RequireMinArgs(os.Args, 4, "missing arguments for decipher\n\n"+cliutil.HelpText())
		decipher(os.Args[2], os.Args[3])
	case "genkey":
		cliutil.RequireMinArgs(os.Args, 4, "missing arguments for genkey\n\n"+cliutil.HelpText())
		genkey(os.Args[2], os.Args[3])
	default:
		cliutil.Die("unknown command: %s\n\n%s", os.Args[1], cliutil.HelpText())
	}
}

func encipher(keyFile string, msgArgs []string) {
	msg := readMessage(msgArgs)
	defer clear(msg)

	keyID := filepath.Base(keyFile)

	envelope, remaining, err := metadata.Encipher(keyFile, keyID, msg)
	if err != nil {
		cliutil.Die("%v", err)
	}

	fmt.Println(envelope)
	printKeyStatus(keyFile, remaining)
}

// readMessage returns the message to encipher: the argument if one was given,
// otherwise (or for "-") stdin. Reading stdin keeps the plaintext out of argv,
// where other local users can see it via ps, and out of shell history.
func readMessage(args []string) []byte {
	if len(args) > 0 && args[0] != "-" {
		return []byte(args[0])
	}

	if info, err := os.Stdin.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
		fmt.Fprintln(os.Stderr, "Enter message, then press Ctrl-D:")
	}
	msg, err := io.ReadAll(os.Stdin)
	if err != nil {
		cliutil.Die("error reading message from stdin: %v", err)
	}

	// Strip one trailing newline so `echo msg | otp encipher key` enciphers the
	// same bytes as `otp encipher key msg`.
	msg = bytes.TrimSuffix(msg, []byte("\n"))

	// Refuse before touching the key file, so an accidental empty stdin does
	// not burn key bytes on an empty message.
	if len(msg) == 0 {
		cliutil.Die("no message on stdin; nothing enciphered, no key bytes used")
	}
	return msg
}

func decipher(keyFile, envelope string) {
	keyID := filepath.Base(keyFile)

	plaintext, remaining, err := metadata.Decipher(keyFile, keyID, envelope)
	if err != nil {
		cliutil.Die("%v", err)
	}

	fmt.Println(string(plaintext))
	printKeyStatus(keyFile, remaining)
}

func printKeyStatus(keyFile string, remaining int) {
	if remaining == 0 {
		fmt.Fprintf(os.Stderr, "key fully consumed, key file removed: %s\n", keyFile)
	} else {
		fmt.Fprintf(os.Stderr, "%d key bytes remaining in %s\n", remaining, keyFile)
	}
}

func genkey(keyFile, lengthStr string) {
	length, err := strconv.Atoi(lengthStr)
	if err != nil || length <= 0 {
		cliutil.Die("length must be a positive integer")
	}

	key, err := keymanagement.GenKey(length)
	if err != nil {
		cliutil.Die("error generating key: %v", err)
	}

	defer clear(key)

	if err := keymanagement.WriteKey(keyFile, key); err != nil {
		if errors.Is(err, keymanagement.ErrKeyExists) {
			cliutil.Die("key file already exists, refusing to overwrite: %s", keyFile)
		}
		cliutil.Die("error writing key file: %v", err)
	}

	fmt.Fprintf(os.Stderr, "wrote %d-byte key to %s\n", length, keyFile)
}
