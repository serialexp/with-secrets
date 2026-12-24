package store

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
)

// fixture is a sealed store registered to some fake keys, with everything a
// test needs to open it.
type fixture struct {
	data    []byte
	pass    string
	passKey []byte
	hk      []byte
	keys    []fakeKey
	want    *Store
}

func newFixture(t *testing.T, pass string, labels ...string) fixture {
	t.Helper()
	if len(labels) == 0 {
		labels = []string{"primary"}
	}
	var keys []fakeKey
	for _, l := range labels {
		keys = append(keys, newFakeKey(t, l))
	}
	h, hk := newTestHeader(t, testParams, keys...)
	want := sampleStore()
	if _, err := want.EnsureIdentity(); err != nil {
		t.Fatal(err)
	}
	passKey := DerivePassKey([]byte(pass), h)
	data, err := seal(passKey, hk, h, want)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{data: data, pass: pass, passKey: passKey, hk: hk, keys: keys, want: want}
}

// openWithTouch opens an envelope the way the CLI does: the passphrase plus a
// touch on the key with the given label.
func openWithTouch(t *testing.T, data []byte, pass string, k fakeKey) (*Store, error) {
	t.Helper()
	h, _, ct, aad, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	i := h.SlotIndex(k.label)
	if i < 0 {
		return nil, ErrNoSuchKey
	}
	hk, err := UnwrapHardwareKey(h, i, k.hmacOut)
	if err != nil {
		return nil, err
	}
	key, err := DeriveKey([]byte(pass), hk, h)
	if err != nil {
		t.Fatal(err)
	}
	return Decrypt(key, h, ct, aad)
}

func mustParse(t *testing.T, data []byte) Header {
	t.Helper()
	h, _, _, _, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// --- Rotate -------------------------------------------------------------------

func TestRotateNewPassphraseOpensWithSameContents(t *testing.T) {
	f := newFixture(t, "old passphrase", "a", "b")
	rotated, err := Rotate(f.data, f.passKey, f.hk, []byte("new passphrase"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	// Either registered key still works with the new passphrase.
	for _, k := range f.keys {
		got, err := openWithTouch(t, rotated, "new passphrase", k)
		if err != nil {
			t.Fatalf("key %s: %v", k.label, err)
		}
		if !reflect.DeepEqual(got, f.want) {
			t.Errorf("contents changed across rotation:\n got  %+v\n want %+v", got, f.want)
		}
	}
	_, oldIdx, _, _, _ := ParseHeader(f.data)
	_, newIdx, _, _, _ := ParseHeader(rotated)
	if !reflect.DeepEqual(oldIdx, newIdx) {
		t.Errorf("name index changed: %+v -> %+v", oldIdx, newIdx)
	}
}

func TestRotateOldPassphraseNoLongerOpens(t *testing.T) {
	f := newFixture(t, "old passphrase")
	rotated, err := Rotate(f.data, f.passKey, f.hk, []byte("new passphrase"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openWithTouch(t, rotated, "old passphrase", f.keys[0]); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("old passphrase: got %v, want ErrDecrypt", err)
	}
}

func TestRotateStillNeedsTheYubiKey(t *testing.T) {
	f := newFixture(t, "old passphrase")
	rotated, err := Rotate(f.data, f.passKey, f.hk, []byte("new passphrase"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	impostor := newFakeKey(t, "primary") // same label, different key
	if _, err := openWithTouch(t, rotated, "new passphrase", impostor); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("new passphrase with another key: got %v, want ErrDecrypt", err)
	}
}

// Rotate must prove the factors it was handed open the current envelope before
// sealing a new one: a wrong (or zeroed) hardware key would otherwise produce a
// store no YubiKey can ever open again.
func TestRotateRefusesFactorsThatDoNotOpenTheOldStore(t *testing.T) {
	f := newFixture(t, "old passphrase")
	if _, err := Rotate(f.data, f.passKey, make([]byte, 32), []byte("new"), testParams); !errors.Is(err, ErrDecrypt) {
		t.Errorf("wrong hardware key: got %v, want ErrDecrypt", err)
	}
	wrongPassKey := bytes.Clone(f.passKey)
	wrongPassKey[0] ^= 0xFF
	if _, err := Rotate(f.data, wrongPassKey, f.hk, []byte("new"), testParams); !errors.Is(err, ErrDecrypt) {
		t.Errorf("wrong passphrase key: got %v, want ErrDecrypt", err)
	}
}

func TestRotateKeepsKeysAndRefreshesSalt(t *testing.T) {
	f := newFixture(t, "old passphrase", "a", "b")
	oh := mustParse(t, f.data)
	params := Params{Time: 2, Memory: 16 * 1024, Threads: 2}
	rotated, err := Rotate(f.data, f.passKey, f.hk, []byte("new passphrase"), params)
	if err != nil {
		t.Fatal(err)
	}
	nh := mustParse(t, rotated)
	if !sameSlots(nh.Slots, oh.Slots) {
		t.Error("slots changed; a passphrase rotation must not touch the keys")
	}
	if !bytes.Equal(nh.HMACSalt, oh.HMACSalt) {
		t.Error("hmac salt changed; a passphrase rotation must not change the touch")
	}
	if bytes.Equal(nh.Salt, oh.Salt) {
		t.Error("Argon2id salt was reused; rotation must pick a fresh one")
	}
	if bytes.Equal(nh.Nonce, oh.Nonce) {
		t.Error("nonce was reused")
	}
	if nh.Params != params {
		t.Errorf("params = %+v, want %+v", nh.Params, params)
	}
}

func TestRotateKeepsTheRekeyFlag(t *testing.T) {
	f := newFixture(t, "pw", "a", "b")
	removed, err := RemoveKey(f.data, f.passKey, f.hk, "b")
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := Rotate(removed, f.passKey, f.hk, []byte("new passphrase"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	if !mustParse(t, rotated).RekeyNeeded {
		t.Error("rotation cleared the re-key flag; only Rekey may")
	}
}

func TestRotateDoesNotMutateInput(t *testing.T) {
	f := newFixture(t, "old passphrase")
	orig := bytes.Clone(f.data)
	if _, err := Rotate(f.data, f.passKey, f.hk, []byte("new passphrase"), testParams); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.data, orig) {
		t.Error("Rotate mutated the old envelope")
	}
}

func TestRotateRejectsEmptyPassphrase(t *testing.T) {
	f := newFixture(t, "old passphrase")
	if _, err := Rotate(f.data, f.passKey, f.hk, nil, testParams); !errors.Is(err, ErrEmptyPassphrase) {
		t.Fatalf("got %v, want ErrEmptyPassphrase", err)
	}
}

func TestSamePassKDF(t *testing.T) {
	f := newFixture(t, "old passphrase")
	h := mustParse(t, f.data)

	// A normal write only changes the nonce: the cached passKey still applies.
	same := h
	same.Nonce = make([]byte, len(h.Nonce))
	if !SamePassKDF(h, same) {
		t.Error("headers differing only by nonce should share a passphrase KDF")
	}

	// Adding a key keeps the passphrase KDF too.
	nk := newFakeKey(t, "spare")
	added, err := AddKey(f.data, f.passKey, f.hk, nk.label, nk.cred, nk.hmacOut)
	if err != nil {
		t.Fatal(err)
	}
	if !SamePassKDF(h, mustParse(t, added)) {
		t.Error("adding a key must not change the passphrase KDF")
	}

	rotated, err := Rotate(f.data, f.passKey, f.hk, []byte("new passphrase"), h.Params)
	if err != nil {
		t.Fatal(err)
	}
	if SamePassKDF(h, mustParse(t, rotated)) {
		t.Error("a rotated header must not share the old passphrase KDF")
	}

	stronger := h
	stronger.Params.Time++
	if SamePassKDF(h, stronger) {
		t.Error("different Argon2id params must not count as the same KDF")
	}
}

// --- AddKey -------------------------------------------------------------------

func TestAddKeyBothKeysOpenTheStore(t *testing.T) {
	f := newFixture(t, "pw")
	nk := newFakeKey(t, "spare")
	out, err := AddKey(f.data, f.passKey, f.hk, nk.label, nk.cred, nk.hmacOut)
	if err != nil {
		t.Fatal(err)
	}
	h := mustParse(t, out)
	if got := h.Labels(); !reflect.DeepEqual(got, []string{"primary", "spare"}) {
		t.Fatalf("labels = %v", got)
	}
	for _, k := range []fakeKey{f.keys[0], nk} {
		got, err := openWithTouch(t, out, "pw", k)
		if err != nil {
			t.Fatalf("key %s: %v", k.label, err)
		}
		if !reflect.DeepEqual(got, f.want) {
			t.Errorf("key %s: contents changed", k.label)
		}
	}
	// The passphrase and the existing key's wrap are untouched.
	oh := mustParse(t, f.data)
	if !SamePassKDF(oh, h) || !sameSlots(h.Slots[:1], oh.Slots) {
		t.Error("adding a key changed the passphrase KDF or the existing slot")
	}
}

func TestAddKeyStillNeedsThePassphrase(t *testing.T) {
	f := newFixture(t, "pw")
	nk := newFakeKey(t, "spare")
	out, err := AddKey(f.data, f.passKey, f.hk, nk.label, nk.cred, nk.hmacOut)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openWithTouch(t, out, "not pw", nk); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("new key with the wrong passphrase: got %v, want ErrDecrypt", err)
	}
}

func TestAddKeyRefusesFactorsThatDoNotOpenTheStore(t *testing.T) {
	f := newFixture(t, "pw")
	nk := newFakeKey(t, "spare")
	if _, err := AddKey(f.data, f.passKey, make([]byte, 32), nk.label, nk.cred, nk.hmacOut); !errors.Is(err, ErrDecrypt) {
		t.Errorf("wrong hardware key: got %v, want ErrDecrypt", err)
	}
	wrongPassKey := bytes.Clone(f.passKey)
	wrongPassKey[0] ^= 1
	if _, err := AddKey(f.data, wrongPassKey, f.hk, nk.label, nk.cred, nk.hmacOut); !errors.Is(err, ErrDecrypt) {
		t.Errorf("wrong passphrase key: got %v, want ErrDecrypt", err)
	}
}

func TestAddKeyRefusesDuplicates(t *testing.T) {
	f := newFixture(t, "pw")
	if _, err := AddKey(f.data, f.passKey, f.hk, "primary", randBytes(t, 8), randBytes(t, 32)); !errors.Is(err, ErrDuplicateLabel) {
		t.Errorf("duplicate label: got %v", err)
	}
	if _, err := AddKey(f.data, f.passKey, f.hk, "other", f.keys[0].cred, randBytes(t, 32)); !errors.Is(err, ErrDuplicateCred) {
		t.Errorf("duplicate credential: got %v", err)
	}
	if _, err := AddKey(f.data, f.passKey, f.hk, "no good", randBytes(t, 8), randBytes(t, 32)); !errors.Is(err, ErrBadLabel) {
		t.Errorf("bad label: got %v", err)
	}
}

// --- RemoveKey ----------------------------------------------------------------

func TestRemoveKeyDropsItAndFlagsRekey(t *testing.T) {
	f := newFixture(t, "pw", "old", "new")
	out, err := RemoveKey(f.data, f.passKey, f.hk, "old")
	if err != nil {
		t.Fatal(err)
	}
	h := mustParse(t, out)
	if got := h.Labels(); !reflect.DeepEqual(got, []string{"new"}) {
		t.Fatalf("labels = %v", got)
	}
	if !h.RekeyNeeded {
		t.Error("removing a key without re-keying must flag the store")
	}
	if _, err := openWithTouch(t, out, "pw", f.keys[1]); err != nil {
		t.Fatalf("remaining key: %v", err)
	}
	if _, err := openWithTouch(t, out, "pw", f.keys[0]); !errors.Is(err, ErrNoSuchKey) {
		t.Fatalf("removed key: got %v, want it to have no slot", err)
	}
}

func TestRemoveKeyRefusals(t *testing.T) {
	f := newFixture(t, "pw")
	if _, err := RemoveKey(f.data, f.passKey, f.hk, "primary"); !errors.Is(err, ErrLastKey) {
		t.Errorf("last key: got %v, want ErrLastKey", err)
	}
	f2 := newFixture(t, "pw", "a", "b")
	if _, err := RemoveKey(f2.data, f2.passKey, f2.hk, "c"); !errors.Is(err, ErrNoSuchKey) {
		t.Errorf("unknown label: got %v, want ErrNoSuchKey", err)
	}
	if _, err := RemoveKey(f2.data, f2.passKey, make([]byte, 32), "b"); !errors.Is(err, ErrDecrypt) {
		t.Errorf("wrong hardware key: got %v, want ErrDecrypt", err)
	}
}

// --- Rekey --------------------------------------------------------------------

func hmacOuts(keys ...fakeKey) [][]byte {
	out := make([][]byte, len(keys))
	for i, k := range keys {
		out[i] = k.hmacOut
	}
	return out
}

func TestRekeyRemainingKeysOpenAndFlagClears(t *testing.T) {
	f := newFixture(t, "pw", "old", "a", "b")
	removed, err := RemoveKey(f.data, f.passKey, f.hk, "old")
	if err != nil {
		t.Fatal(err)
	}
	out, err := Rekey(removed, f.passKey, hmacOuts(f.keys[1], f.keys[2]))
	if err != nil {
		t.Fatal(err)
	}
	h := mustParse(t, out)
	if h.RekeyNeeded {
		t.Error("Rekey must clear the flag")
	}
	for _, k := range f.keys[1:] {
		got, err := openWithTouch(t, out, "pw", k)
		if err != nil {
			t.Fatalf("key %s: %v", k.label, err)
		}
		if !reflect.DeepEqual(got, f.want) {
			t.Errorf("key %s: contents changed", k.label)
		}
	}
	if !SamePassKDF(mustParse(t, f.data), h) {
		t.Error("re-keying must not change the passphrase")
	}
}

// The point of re-keying: the removed key, even with the passphrase and an old
// copy of the file, gets only the old hardware key, which no longer opens the
// current store.
func TestRekeyCutsOffTheRemovedKey(t *testing.T) {
	f := newFixture(t, "pw", "lost", "kept")
	removed, err := RemoveKey(f.data, f.passKey, f.hk, "lost")
	if err != nil {
		t.Fatal(err)
	}

	// Without a re-key, the old copy hands the attacker the current hardware key.
	oldCopy := mustParse(t, f.data)
	leaked, err := UnwrapHardwareKey(oldCopy, 0, f.keys[0].hmacOut)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkWith(t, removed, f.passKey, leaked); err != nil {
		t.Fatalf("expected the un-rekeyed store to still open with the leaked key: %v", err)
	}

	rekeyed, err := Rekey(removed, f.passKey, hmacOuts(f.keys[1]))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkWith(t, rekeyed, f.passKey, leaked); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("leaked old hardware key: got %v, want ErrDecrypt", err)
	}
}

func checkWith(t *testing.T, data, passKey, hk []byte) error {
	t.Helper()
	h, _, ct, aad, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	key, err := CombineKey(passKey, hk)
	if err != nil {
		t.Fatal(err)
	}
	return Check(key, h, ct, aad)
}

func TestRekeyNeedsEveryKey(t *testing.T) {
	f := newFixture(t, "pw", "a", "b")
	if _, err := Rekey(f.data, f.passKey, hmacOuts(f.keys[0])); err == nil {
		t.Error("re-key with one of two touches accepted")
	}
	// A wrong touch for one slot is refused, not wrapped into an unopenable slot.
	if _, err := Rekey(f.data, f.passKey, [][]byte{f.keys[0].hmacOut, randBytes(t, 32)}); !errors.Is(err, ErrDecrypt) {
		t.Errorf("wrong touch: got %v, want ErrDecrypt", err)
	}
	// Touches in the wrong order don't match their slots.
	if _, err := Rekey(f.data, f.passKey, hmacOuts(f.keys[1], f.keys[0])); !errors.Is(err, ErrDecrypt) {
		t.Errorf("swapped touches: got %v, want ErrDecrypt", err)
	}
}

func TestRekeyNeedsThePassphrase(t *testing.T) {
	f := newFixture(t, "pw")
	wrong := bytes.Clone(f.passKey)
	wrong[0] ^= 1
	if _, err := Rekey(f.data, wrong, hmacOuts(f.keys[0])); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v, want ErrDecrypt", err)
	}
}

// Every slot must hold the same hardware key; a store whose slots disagree is
// refused rather than re-keyed around the odd one out.
func TestRekeyRefusesSlotsThatDisagree(t *testing.T) {
	a, b := newFakeKey(t, "a"), newFakeKey(t, "b")
	h, hk := newTestHeader(t, testParams, a)
	other, err := NewHardwareKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.AddSlot(b.label, b.cred, b.hmacOut, other); err != nil {
		t.Fatal(err)
	}
	passKey := DerivePassKey([]byte("pw"), h)
	data, err := seal(passKey, hk, h, sampleStore())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Rekey(data, passKey, hmacOuts(a, b)); err == nil {
		t.Fatal("re-keyed a store whose slots hold different hardware keys")
	}
}

func TestCreateOpensWithBothFactors(t *testing.T) {
	h, err := NewHeader(testParams)
	if err != nil {
		t.Fatal(err)
	}
	k := newFakeKey(t, "primary")
	want := sampleStore()
	out, err := Create(h, []byte("pw"), "primary", k.cred, k.hmacOut, want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := openWithTouch(t, out, "pw", k)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("contents differ:\n got  %+v\n want %+v", got, want)
	}
	ph := mustParse(t, out)
	if len(ph.Slots) != 1 || ph.Slots[0].Label != "primary" || ph.RekeyNeeded {
		t.Errorf("header: %+v", ph)
	}
	if !bytes.Equal(ph.HMACSalt, h.HMACSalt) || !bytes.Equal(ph.Salt, h.Salt) {
		t.Error("Create must keep the header's salts (the touch used h.HMACSalt)")
	}
	if _, err := openWithTouch(t, out, "wrong", k); !errors.Is(err, ErrDecrypt) {
		t.Errorf("wrong passphrase: got %v, want ErrDecrypt", err)
	}
}

func TestCreateRefuses(t *testing.T) {
	h, err := NewHeader(testParams)
	if err != nil {
		t.Fatal(err)
	}
	k := newFakeKey(t, "primary")
	if _, err := Create(h, nil, "primary", k.cred, k.hmacOut, NewStore()); !errors.Is(err, ErrEmptyPassphrase) {
		t.Errorf("empty passphrase: got %v", err)
	}
	if _, err := Create(h, []byte("pw"), "bad label", k.cred, k.hmacOut, NewStore()); !errors.Is(err, ErrBadLabel) {
		t.Errorf("bad label: got %v", err)
	}
	if _, err := Create(h, []byte("pw"), "primary", k.cred, make([]byte, 32), NewStore()); !errors.Is(err, ErrBadHMAC) {
		t.Errorf("zero hmac: got %v", err)
	}
	f := newFixture(t, "pw")
	if _, err := Create(mustParse(t, f.data), []byte("pw"), "x", k.cred, k.hmacOut, NewStore()); err == nil {
		t.Error("Create accepted a header that already has keys")
	}
}

func TestAddKeyKeepsRekeyFlag(t *testing.T) {
	f := newFixture(t, "pw", "a", "b")
	removed, err := RemoveKey(f.data, f.passKey, f.hk, "b")
	if err != nil {
		t.Fatal(err)
	}
	c := newFakeKey(t, "c")
	out, err := AddKey(removed, f.passKey, f.hk, "c", c.cred, c.hmacOut)
	if err != nil {
		t.Fatal(err)
	}
	if !mustParse(t, out).RekeyNeeded {
		t.Error("adding a key must not clear the re-key flag: the removed key still knows the hardware key")
	}
}
