package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"with-secrets/internal/fido"
	"with-secrets/internal/store"
)

// defaultKeyLabel names the YubiKey registered by `init` or `migrate` when no
// label is given.
const defaultKeyLabel = "primary"

const keyUsage = `usage:
  with-secrets key list                       list registered YubiKeys (no touch)
  with-secrets key add LABEL                  register another YubiKey
  with-secrets key rm LABEL [--rekey|--no-rekey]
                                              unregister a YubiKey
  with-secrets key rekey                      fresh hardware key for every registered YubiKey`

// cmdKey manages the YubiKeys registered with the store. Any registered key
// (plus the passphrase) unlocks it; see package store for how the keys share
// the store's hardware key.
func cmdKey(args []string) error {
	if len(args) == 0 {
		return errors.New(keyUsage)
	}
	switch args[0] {
	case "list", "ls":
		return cmdKeyList(args[1:])
	case "add":
		return cmdKeyAdd(args[1:])
	case "rm", "remove":
		return cmdKeyRm(args[1:])
	case "rekey":
		return cmdKeyRekey(args[1:])
	default:
		return fmt.Errorf("unknown key command %q\n%s", args[0], keyUsage)
	}
}

// cmdKeyList prints the registered keys from the cleartext header: no
// passphrase or touch needed.
func cmdKeyList(args []string) error {
	if len(args) != 0 {
		return errors.New(keyUsage)
	}
	f, err := readStore()
	if err != nil {
		return err
	}
	printKeys(os.Stdout, f.h)
	return nil
}

func printKeys(w io.Writer, h store.Header) {
	fmt.Fprintln(w, "Registered YubiKeys:")
	for _, l := range h.Labels() {
		fmt.Fprintln(w, "  "+l)
	}
	if h.RekeyNeeded {
		fmt.Fprintln(w, "\nRe-key needed: a key was removed without re-keying. Run `ws key rekey` with all of the keys above plugged in.")
	}
}

// checkAddLabel validates a label for a new key against the store, before any
// passphrase or touch is asked for.
func checkAddLabel(h store.Header, label string) error {
	if !store.ValidLabel(label) {
		return store.ErrBadLabel
	}
	if h.SlotIndex(label) >= 0 {
		return fmt.Errorf("a YubiKey labelled %q is already registered", label)
	}
	if len(h.Slots) >= store.MaxSlots {
		return fmt.Errorf("%w (at most %d)", store.ErrTooManySlots, store.MaxSlots)
	}
	return nil
}

// cmdKeyAdd registers another YubiKey: the passphrase and a touch on a
// registered key unlock the store, then the new key is enrolled (touch) and
// touched once more so the store's hardware key can be wrapped for it. Both
// keys may stay plugged in throughout.
func cmdKeyAdd(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: with-secrets key add LABEL")
	}
	label := args[0]
	f, err := readStore()
	if err != nil {
		return err
	}
	if err := checkAddLabel(f.h, label); err != nil {
		return err
	}

	fmt.Fprintln(os.Stderr, "First unlock the store with your existing YubiKey; then the new one is registered.")
	u, err := unlockFactors("Passphrase: ", true)
	if err != nil {
		return err
	}
	defer u.zero()

	credID, hmacOut, err := enrollKey(u.f.h.CredIDs(), u.f.h.HMACSalt)
	if err != nil {
		return err
	}
	defer store.Zero(hmacOut)

	data, err := store.AddKey(u.f.raw, u.passKey, u.hk, label, credID, hmacOut)
	if err != nil {
		return err
	}
	if err := commitStore(u.f.path, u.f.raw, data); err != nil {
		return err
	}
	fmt.Printf("Registered YubiKey %q. Any registered key, with your passphrase, now unlocks the store.\n", label)
	return nil
}

// enrollKey creates a credential on the one connected YubiKey that holds none
// of exclude (the store's credentials; nil for a new store) and gets its
// hmac-secret output on hmacSalt: from the same touch when the key supports
// hmac-secret-mc, otherwise from a second touch. The caller owns (and must
// Zero) hmacOut.
func enrollKey(exclude [][]byte, hmacSalt []byte) (credID, hmacOut []byte, err error) {
	cdh, err := randCDH()
	if err != nil {
		return nil, nil, err
	}
	type enrolled struct{ credID, hmacOut []byte }
	e, err := touchWithRetry(func() (enrolled, error) {
		dev, err := fido.FindNew(exclude)
		if err != nil {
			return enrolled{}, err
		}
		if dev.OneTouch() {
			fmt.Fprintln(os.Stderr, "Registering the new YubiKey — touch it…")
			credID, hmacOut, err := dev.Enroll(cdh, hmacSalt)
			if err == nil || errors.Is(err, fido.ErrAlreadyRegistered) {
				return enrolled{credID, hmacOut}, err
			}
			// The key advertises one-touch enrolment but failed at it; fall
			// back to the two-touch way rather than repeating the failure.
			fmt.Fprintf(os.Stderr, "One-touch registration didn't work (%v).\n", err)
			dev = dev.WithoutOneTouch()
		}
		fmt.Fprintln(os.Stderr, "Registering the new YubiKey — touch it (1/2)…")
		credID, hmacOut, err := dev.Enroll(cdh, hmacSalt)
		return enrolled{credID, hmacOut}, err
	}, func(err error) bool {
		return promptRetry(enrollReconnectMessage(err, exclude != nil))
	})
	if err != nil {
		return nil, nil, err
	}
	credID = e.credID
	if e.hmacOut != nil {
		// The key returned its hmac-secret output with the same touch.
		return credID, e.hmacOut, nil
	}

	cdh2, err := randCDH()
	if err != nil {
		return nil, nil, err
	}
	t, err := touchWithRetry(func() (touched, error) {
		dev, err := fido.Find([][]byte{credID})
		if err != nil {
			return touched{}, err
		}
		fmt.Fprintln(os.Stderr, "Deriving its key — touch the new YubiKey again (2/2)…")
		_, out, err := dev.HMACSecret(hmacSalt, cdh2)
		return touched{hmacOut: out}, err
	}, promptReconnectKey)
	if err != nil {
		return nil, nil, err
	}
	return credID, t.hmacOut, nil
}

// enrollReconnectMessage is reconnectMessage while looking for the key to
// register. When adding to a store (adding), the registered key was just
// touched to unlock it, so the likely situation is that the new key simply
// isn't plugged in yet.
func enrollReconnectMessage(err error, adding bool) string {
	if adding && errors.Is(err, fido.ErrNoNewDevice) {
		return "Now plug in the new YubiKey (the one you just touched can stay plugged in). If it's in already, unplug it and plug it back in"
	}
	return reconnectMessage(err)
}

// rekeyChoice is whether `key rm` should also re-key.
type rekeyChoice int

const (
	rekeyAsk rekeyChoice = iota
	rekeyYes
	rekeyNo
)

func parseKeyRmArgs(args []string) (label string, choice rekeyChoice, err error) {
	var positional []string
	for _, a := range args {
		switch a {
		case "--rekey":
			if choice == rekeyNo {
				return "", 0, errors.New("--rekey and --no-rekey are mutually exclusive")
			}
			choice = rekeyYes
		case "--no-rekey":
			if choice == rekeyYes {
				return "", 0, errors.New("--rekey and --no-rekey are mutually exclusive")
			}
			choice = rekeyNo
		default:
			if strings.HasPrefix(a, "-") {
				return "", 0, fmt.Errorf("unknown flag %q", a)
			}
			positional = append(positional, a)
		}
	}
	if len(positional) != 1 {
		return "", 0, errors.New("usage: with-secrets key rm LABEL [--rekey|--no-rekey]")
	}
	return positional[0], choice, nil
}

// checkRemoveLabel validates a key removal against the store, before any
// passphrase or touch is asked for.
func checkRemoveLabel(h store.Header, label string) error {
	if h.SlotIndex(label) < 0 {
		return fmt.Errorf("no YubiKey labelled %q is registered (see `ws key list`)", label)
	}
	if len(h.Slots) == 1 {
		return errors.New("refusing to remove the only registered YubiKey: the store could never be opened again")
	}
	return nil
}

// remainingLabels lists the labels left after removing label.
func remainingLabels(h store.Header, label string) []string {
	var out []string
	for _, l := range h.Labels() {
		if l != label {
			out = append(out, l)
		}
	}
	return out
}

// cmdKeyRm unregisters a YubiKey. With a re-key (every remaining key touched)
// the store also gets a fresh hardware key, so the removed key can't open even
// an old copy of the store file's successor. Without one, the store is flagged
// until `ws key rekey` runs.
func cmdKeyRm(args []string) error {
	label, choice, err := parseKeyRmArgs(args)
	if err != nil {
		return err
	}
	f, err := readStore()
	if err != nil {
		return err
	}
	if err := checkRemoveLabel(f.h, label); err != nil {
		return err
	}

	// Decide before any passphrase or touch, so the prompts don't interleave.
	rest := remainingLabels(f.h, label)
	if choice == rekeyAsk {
		yes, err := promptYesNo(fmt.Sprintf(
			"Also re-key, so %q can't open the store even with your passphrase and an old copy of the file?\n"+
				"That needs a touch on every remaining key (%s) now; otherwise run `ws key rekey` later.\nRe-key now?",
			label, strings.Join(rest, ", ")))
		if err != nil {
			return err
		}
		choice = rekeyNo
		if yes {
			choice = rekeyYes
		}
	}

	u, err := unlockFactors("Passphrase: ", false)
	if err != nil {
		return err
	}
	defer u.zero()

	data, err := store.RemoveKey(u.f.raw, u.passKey, u.hk, label)
	if err != nil {
		return err
	}
	if choice == rekeyYes {
		if data, err = rekeyAll(data, u); err != nil {
			return fmt.Errorf("%w; nothing was saved (to remove the key without re-keying, use --no-rekey)", err)
		}
	}
	if err := commitStore(u.f.path, u.f.raw, data); err != nil {
		return err
	}
	if choice == rekeyYes {
		fmt.Printf("Removed YubiKey %q and re-keyed the store.\n", label)
	} else {
		fmt.Printf("Removed YubiKey %q. The store is marked as needing a re-key: run `ws key rekey` with all remaining keys (%s) plugged in.\n",
			label, strings.Join(rest, ", "))
	}
	return nil
}

// cmdKeyRekey gives the store a fresh hardware key wrapped for every
// registered YubiKey (a touch on each), clearing the re-key flag.
func cmdKeyRekey(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: with-secrets key rekey")
	}
	u, err := unlockFactors("Passphrase: ", false)
	if err != nil {
		return err
	}
	defer u.zero()

	data, err := rekeyAll(u.f.raw, u)
	if err != nil {
		return err
	}
	if err := commitStore(u.f.path, u.f.raw, data); err != nil {
		return err
	}
	fmt.Printf("Re-keyed the store for its %d registered YubiKey(s).\n", len(u.f.h.Slots))
	return nil
}

// rekeyAll re-keys envelope data (which u's passphrase opens) by touching each
// of its registered keys. The key u was unlocked with isn't touched again: its
// hmac output is reused, since the hmac salt doesn't change.
func rekeyAll(data []byte, u *unlocked) ([]byte, error) {
	return rekeyWith(data, u, touchSlot)
}

// rekeyWith is rekeyAll with the touch supplied, so tests can stand in for the
// YubiKeys. Slots are matched to u's touch by credential, not index: data may
// have fewer slots than u's header (after a removal).
func rekeyWith(data []byte, u *unlocked, touch func(h store.Header, i int) (touched, error)) ([]byte, error) {
	h, _, _, _, err := store.ParseHeader(data)
	if err != nil {
		return nil, err
	}
	unlockedCred := u.f.h.Slots[u.touch.slot].CredID
	hmacOuts := make([][]byte, len(h.Slots))
	defer func() {
		for _, o := range hmacOuts {
			store.Zero(o)
		}
	}()
	for i, s := range h.Slots {
		if bytes.Equal(s.CredID, unlockedCred) {
			hmacOuts[i] = bytes.Clone(u.touch.hmacOut)
			continue
		}
		t, err := touch(h, i)
		if err != nil {
			return nil, fmt.Errorf("YubiKey %q: %w", s.Label, err)
		}
		hmacOuts[i] = t.hmacOut
	}
	fmt.Fprintln(os.Stderr, "Re-keying…")
	return store.Rekey(data, u.passKey, hmacOuts)
}
