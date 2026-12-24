package store

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
)

// The functions here change an envelope's passphrase or registered YubiKeys.
// Each one takes the complete current envelope and returns a complete new one,
// and follows the same two rules:
//
//  1. Open first. The factors handed in must open the current envelope, so a
//     wrong or zeroed key can never seal a store nobody can reopen.
//  2. Verify after. The new envelope is parsed back and opened from scratch —
//     through the slots the caller has touches for — before it is returned, so
//     an envelope that fails to round-trip is never written over the old one.
//
// Verification zeroes the raw plaintext instead of decoding it, so it leaves no
// extra copy of the secrets in memory.

// openEnvelope parses data and decrypts it with passKey and the hardware key.
func openEnvelope(data, passKey, hk []byte) (Header, *Store, error) {
	h, _, ct, aad, err := ParseHeader(data)
	if err != nil {
		return Header{}, nil, err
	}
	key, err := CombineKey(passKey, hk)
	if err != nil {
		return Header{}, nil, err
	}
	defer Zero(key)
	s, err := Decrypt(key, h, ct, aad)
	if err != nil {
		return Header{}, nil, err
	}
	return h, s, nil
}

// seal encrypts s under passKey and hk with header h.
func seal(passKey, hk []byte, h Header, s *Store) ([]byte, error) {
	key, err := CombineKey(passKey, hk)
	if err != nil {
		return nil, err
	}
	defer Zero(key)
	return Encrypt(key, h, s)
}

// verifyEnvelope parses out, checks that each slot in touched (slot index →
// hmac-secret output) unwraps to hk, and that passKey with hk opens the payload.
func verifyEnvelope(out, passKey, hk []byte, touched map[int][]byte) (Header, error) {
	h, _, ct, aad, err := ParseHeader(out)
	if err != nil {
		return Header{}, fmt.Errorf("store: new envelope does not parse: %w", err)
	}
	for i, hmacOut := range touched {
		got, err := UnwrapHardwareKey(h, i, hmacOut)
		if err != nil {
			return Header{}, fmt.Errorf("store: new envelope's key %d does not unwrap: %w", i, err)
		}
		same := subtle.ConstantTimeCompare(got, hk) == 1
		Zero(got)
		if !same {
			return Header{}, fmt.Errorf("store: new envelope's key %d unwraps to the wrong hardware key", i)
		}
	}
	key, err := CombineKey(passKey, hk)
	if err != nil {
		return Header{}, err
	}
	defer Zero(key)
	if err := Check(key, h, ct, aad); err != nil {
		return Header{}, fmt.Errorf("store: new envelope does not reopen: %w", err)
	}
	return h, nil
}

// sameSlots reports whether a and b register the same keys with the same wraps.
func sameSlots(a, b []Slot) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Label != b[i].Label ||
			!bytes.Equal(a[i].CredID, b[i].CredID) ||
			!bytes.Equal(a[i].WrapNonce, b[i].WrapNonce) ||
			!bytes.Equal(a[i].Wrapped, b[i].Wrapped) {
			return false
		}
	}
	return true
}

// Rotate re-seals the envelope under a new passphrase. oldPassKey is
// DerivePassKey(oldPassphrase, header of data) and hk the hardware key
// unwrapped with a touch on any registered key.
//
// The new header gets a fresh Argon2id salt and the given params; slots, hmac
// salt, hardware key and the re-key flag are kept, so the same touch keeps
// working and no second touch is needed.
func Rotate(data, oldPassKey, hk, newPassphrase []byte, params Params) ([]byte, error) {
	if len(newPassphrase) == 0 {
		return nil, ErrEmptyPassphrase
	}
	if !params.valid() {
		return nil, fmt.Errorf("%w: %+v", ErrBadParams, params)
	}
	h, s, err := openEnvelope(data, oldPassKey, hk)
	if err != nil {
		return nil, err
	}

	nh := h.clone()
	nh.Params = params
	nh.Salt = make([]byte, saltLen)
	if _, err := io.ReadFull(rand.Reader, nh.Salt); err != nil {
		return nil, err
	}
	newPassKey := DerivePassKey(newPassphrase, nh)
	defer Zero(newPassKey)
	out, err := seal(newPassKey, hk, nh, s)
	if err != nil {
		return nil, err
	}

	// Verify with a passKey stretched afresh from what was written.
	ph, _, _, _, err := ParseHeader(out)
	if err != nil {
		return nil, fmt.Errorf("store: rotated envelope does not parse: %w", err)
	}
	if !sameSlots(ph.Slots, h.Slots) || !bytes.Equal(ph.HMACSalt, h.HMACSalt) || ph.RekeyNeeded != h.RekeyNeeded {
		return nil, errors.New("store: rotated envelope lost its YubiKey slots")
	}
	vPassKey := DerivePassKey(newPassphrase, ph)
	defer Zero(vPassKey)
	if _, err := verifyEnvelope(out, vPassKey, hk, nil); err != nil {
		return nil, err
	}
	return out, nil
}

// Create seals a new store: h is a fresh header from NewHeader (no slots yet),
// and the YubiKey that answered hmacOut for credID with h.HMACSalt becomes its
// first key, labelled label. A random hardware key is drawn and wrapped for it.
// The result is checked to reopen, like every other envelope operation.
func Create(h Header, passphrase []byte, label string, credID, hmacOut []byte, s *Store) ([]byte, error) {
	if len(h.Slots) != 0 {
		return nil, errors.New("store: Create needs a header with no keys registered")
	}
	if len(passphrase) == 0 {
		return nil, ErrEmptyPassphrase
	}
	hk, err := NewHardwareKey()
	if err != nil {
		return nil, err
	}
	defer Zero(hk)
	nh := h.clone()
	if err := nh.AddSlot(label, credID, hmacOut, hk); err != nil {
		return nil, err
	}
	passKey := DerivePassKey(passphrase, nh)
	defer Zero(passKey)
	out, err := seal(passKey, hk, nh, s)
	if err != nil {
		return nil, err
	}
	if _, err := verifyEnvelope(out, passKey, hk, map[int][]byte{0: hmacOut}); err != nil {
		return nil, err
	}
	return out, nil
}

// AddKey registers another YubiKey. passKey and hk open the current envelope;
// newHMACOut is the new key's hmac-secret output for credID with the store's
// hmac salt (the caller enrolled credID on the new key and touched it). The
// existing hardware key is wrapped for the new key, so nothing else changes and
// the other keys keep working untouched.
func AddKey(data, passKey, hk []byte, label string, credID, newHMACOut []byte) ([]byte, error) {
	h, s, err := openEnvelope(data, passKey, hk)
	if err != nil {
		return nil, err
	}
	nh := h.clone()
	if err := nh.AddSlot(label, credID, newHMACOut, hk); err != nil {
		return nil, err
	}
	out, err := seal(passKey, hk, nh, s)
	if err != nil {
		return nil, err
	}
	if _, err := verifyEnvelope(out, passKey, hk, map[int][]byte{len(nh.Slots) - 1: newHMACOut}); err != nil {
		return nil, err
	}
	return out, nil
}

// RemoveKey unregisters the key with the given label. The hardware key is
// kept, so the removed key — with the passphrase and an old copy of the file —
// could still recover it; the new envelope is therefore flagged RekeyNeeded
// until Rekey runs. To remove and re-key in one go, pass RemoveKey's output
// straight to Rekey.
func RemoveKey(data, passKey, hk []byte, label string) ([]byte, error) {
	h, s, err := openEnvelope(data, passKey, hk)
	if err != nil {
		return nil, err
	}
	i := h.SlotIndex(label)
	if i < 0 {
		return nil, fmt.Errorf("%w: %q", ErrNoSuchKey, label)
	}
	if len(h.Slots) == 1 {
		return nil, ErrLastKey
	}
	nh := h.clone()
	nh.Slots = append(nh.Slots[:i], nh.Slots[i+1:]...)
	nh.RekeyNeeded = true
	out, err := seal(passKey, hk, nh, s)
	if err != nil {
		return nil, err
	}
	ph, err := verifyEnvelope(out, passKey, hk, nil)
	if err != nil {
		return nil, err
	}
	if ph.SlotIndex(label) >= 0 {
		return nil, errors.New("store: removed key is still registered")
	}
	return out, nil
}

// Rekey draws a fresh hardware key and wraps it for every registered key,
// clearing RekeyNeeded. hmacOuts holds each slot's hmac-secret output, in slot
// order — a touch on every key. Each one must unwrap the current hardware key
// (so a wrong touch is refused), and each is checked to unwrap the new one.
// Afterwards a removed key can no longer open the store, even from an old copy
// of the file plus the passphrase: what it unwraps there is the old hardware key.
func Rekey(data, passKey []byte, hmacOuts [][]byte) ([]byte, error) {
	h, _, _, _, err := ParseHeader(data)
	if err != nil {
		return nil, err
	}
	if len(hmacOuts) != len(h.Slots) {
		return nil, fmt.Errorf("store: re-key needs a touch on all %d registered keys, got %d", len(h.Slots), len(hmacOuts))
	}
	var oldHK []byte
	defer func() { Zero(oldHK) }()
	for i, hmacOut := range hmacOuts {
		got, err := UnwrapHardwareKey(h, i, hmacOut)
		if err != nil {
			return nil, fmt.Errorf("store: key %q: %w", h.Slots[i].Label, err)
		}
		if oldHK == nil {
			oldHK = got
			continue
		}
		same := subtle.ConstantTimeCompare(got, oldHK) == 1
		Zero(got)
		if !same {
			return nil, fmt.Errorf("store: key %q holds a different hardware key than %q", h.Slots[i].Label, h.Slots[0].Label)
		}
	}
	_, s, err := openEnvelope(data, passKey, oldHK)
	if err != nil {
		return nil, err
	}

	newHK, err := NewHardwareKey()
	if err != nil {
		return nil, err
	}
	defer Zero(newHK)
	nh := h.clone()
	nh.RekeyNeeded = false
	touched := make(map[int][]byte, len(hmacOuts))
	for i := range nh.Slots {
		if err := nh.Slots[i].wrap(hmacOuts[i], newHK); err != nil {
			return nil, err
		}
		touched[i] = hmacOuts[i]
	}
	out, err := seal(passKey, newHK, nh, s)
	if err != nil {
		return nil, err
	}
	if _, err := verifyEnvelope(out, passKey, newHK, touched); err != nil {
		return nil, err
	}
	return out, nil
}
