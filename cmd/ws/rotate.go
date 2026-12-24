package main

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"os"

	"with-secrets/internal/store"
)

// cmdRotate changes the store's passphrase. It needs the current passphrase and
// one touch on any registered YubiKey: the hardware key unwrapped through that
// touch both opens the store and (unchanged, since the slots are kept) seals
// the new envelope, which gets a fresh Argon2id salt and the current default
// params. The new envelope is verified to reopen before it replaces the old
// one, and it is only written if no other ws command saved in the meantime.
//
// Only the live store changes: backups or copies of the old file still open
// with the old passphrase (and a YubiKey registered at the time).
func cmdRotate(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: with-secrets rotate")
	}

	// Catches a mistyped current passphrase before asking for the new one.
	u, err := unlockFactors("Current passphrase: ", false)
	if err != nil {
		return err
	}
	defer u.zero()

	next, err := promptNewPassphrase()
	if err != nil {
		return err
	}
	defer store.Zero(next)
	if err := refuseSamePassphrase(next, u.passKey, u.f.h); err != nil {
		return err
	}

	fmt.Fprintln(os.Stderr, "Re-encrypting…")
	data, err := store.Rotate(u.f.raw, u.passKey, u.hk, next, store.DefaultParams())
	if err != nil {
		return err
	}
	if err := commitStore(u.f.path, u.f.raw, data); err != nil {
		return err
	}
	fmt.Println("Passphrase changed. Any open `ws session` must be restarted.")
	return nil
}

// errSamePassphrase is returned when the new passphrase equals the current one.
var errSamePassphrase = errors.New("the new passphrase is the same as the current one; nothing changed")

// refuseSamePassphrase compares next against the current passphrase by
// stretching it under the current header and comparing with the current
// passKey, so the current passphrase itself needn't be kept in memory.
func refuseSamePassphrase(next, currentPassKey []byte, h store.Header) error {
	k := store.DerivePassKey(next, h)
	defer store.Zero(k)
	if subtle.ConstantTimeCompare(k, currentPassKey) == 1 {
		return errSamePassphrase
	}
	return nil
}
