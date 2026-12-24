package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"with-secrets/internal/fido"
	"with-secrets/internal/store"
)

// cmdMigrate upgrades a version 1 store (a single YubiKey) to the current
// format, which can register several. The passphrase and the YubiKey stay the
// same: one touch opens the old store and wraps the new hardware key for that
// key, registered as LABEL (default "primary"). Every other command refuses a
// version 1 store and points here.
func cmdMigrate(args []string) error {
	if len(args) > 1 {
		return errors.New("usage: with-secrets migrate [LABEL]")
	}
	label := defaultKeyLabel
	if len(args) == 1 {
		label = args[0]
	}
	if !store.ValidLabel(label) {
		return store.ErrBadLabel
	}

	path, err := storePath()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("no store found at %s", path)
		}
		return err
	}
	if _, _, _, _, err := store.ParseHeader(data); err == nil {
		return errors.New("the store already uses the current format; nothing to migrate")
	} else if !errors.Is(err, store.ErrNeedsMigration) {
		return err
	}
	v1, _, _, err := store.ParseV1Header(data)
	if err != nil {
		return err
	}

	pass, err := readSecret("Passphrase: ")
	if err != nil {
		return err
	}
	passKey := v1.DerivePassKey(pass)
	store.Zero(pass)
	defer store.Zero(passKey)

	cdh, err := randCDH()
	if err != nil {
		return err
	}
	t, err := touchWithRetry(func() (touched, error) {
		dev, err := fido.Find([][]byte{v1.CredID})
		if err != nil {
			return touched{}, err
		}
		fmt.Fprintln(os.Stderr, "Touch your YubiKey…")
		_, out, err := dev.HMACSecret(v1.HMACSalt, cdh)
		return touched{hmacOut: out}, err
	}, promptReconnectKey)
	if err != nil {
		return err
	}
	defer store.Zero(t.hmacOut)

	out, err := store.Migrate(data, passKey, t.hmacOut, label)
	if err != nil {
		return err
	}
	backup := path + ".v1.bak"
	if err := writeBackup(backup, data); err != nil {
		return err
	}
	if err := commitStore(path, data, out); err != nil {
		// Nothing changed, so the backup is just a stray copy.
		_ = os.Remove(backup)
		return err
	}
	fmt.Printf("Upgraded the store; your YubiKey is registered as %q.\n", label)
	fmt.Printf("The old file is kept at %s; delete it once you've checked the store works.\n", backup)
	fmt.Println("Add a spare YubiKey with `ws key add LABEL`.")
	return nil
}

// writeBackup writes data to a new file at path (0600), refusing to replace
// anything already there, and syncs it before returning.
func writeBackup(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("a backup already exists at %s; move it away and re-run", path)
		}
		return fmt.Errorf("backup: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return fmt.Errorf("backup: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(path)
		return fmt.Errorf("backup: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return fmt.Errorf("backup: %w", err)
	}
	return syncDir(filepath.Dir(path))
}
