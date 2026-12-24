package store

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"testing"
)

// fakeKey stands in for a YubiKey: a random credential id and the hmac-secret
// output it would produce for the store's hmac salt, so tests need no hardware.
type fakeKey struct {
	label   string
	cred    []byte
	hmacOut []byte
}

func randBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		t.Fatal(err)
	}
	return b
}

func newFakeKey(t *testing.T, label string) fakeKey {
	t.Helper()
	return fakeKey{label: label, cred: randBytes(t, 64), hmacOut: randBytes(t, 32)}
}

// testParams are cheap Argon2id params that keep the tests fast.
var testParams = Params{Time: 1, Memory: 8 * 1024, Threads: 1}

// newTestHeader builds a header with random salts and one slot per fake key,
// all wrapping the same fresh hardware key, which it returns.
func newTestHeader(t *testing.T, params Params, keys ...fakeKey) (Header, []byte) {
	t.Helper()
	h, err := NewHeader(params)
	if err != nil {
		t.Fatal(err)
	}
	hk, err := NewHardwareKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if err := h.AddSlot(k.label, k.cred, k.hmacOut, hk); err != nil {
			t.Fatal(err)
		}
	}
	return h, hk
}

// testHeader builds a one-key header and returns it with the master key for the
// given passphrase and the hardware key.
func testHeader(t *testing.T, passphrase string) (Header, []byte, []byte) {
	t.Helper()
	h, hk := newTestHeader(t, testParams, newFakeKey(t, "primary"))
	key, err := DeriveKey([]byte(passphrase), hk, h)
	if err != nil {
		t.Fatal(err)
	}
	return h, key, hk
}

func sampleStore() *Store {
	s := NewStore()
	s.SetGlobal("GITHUB_TOKEN", "ghtok")
	s.Set("acme", "DATABASE_URL", "postgres://acme")
	s.Set("beta", "DATABASE_URL", "postgres://beta")
	return s
}

func TestRoundTrip(t *testing.T) {
	h, key, _ := testHeader(t, "correct horse battery staple")
	in := sampleStore()

	data, err := Encrypt(key, h, in)
	if err != nil {
		t.Fatal(err)
	}
	h2, idx, ct, aad, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	// The cleartext index must describe the structure without decryption.
	if len(idx.Global) != 1 || idx.Global[0] != "GITHUB_TOKEN" {
		t.Errorf("index.Global = %v, want [GITHUB_TOKEN]", idx.Global)
	}
	if got := idx.Scopes["acme"]; len(got) != 1 || got[0] != "DATABASE_URL" {
		t.Errorf("index.Scopes[acme] = %v, want [DATABASE_URL]", got)
	}
	if _, ok := idx.Scopes["beta"]; !ok {
		t.Errorf("index missing scope beta: %v", idx.Scopes)
	}

	got, err := Decrypt(key, h2, ct, aad)
	if err != nil {
		t.Fatal(err)
	}

	if v, _ := got.Resolve("acme", "DATABASE_URL"); v != "postgres://acme" {
		t.Errorf("acme DATABASE_URL = %q", v)
	}
	if v, _ := got.Resolve("beta", "DATABASE_URL"); v != "postgres://beta" {
		t.Errorf("beta DATABASE_URL = %q", v)
	}
	// Global fallback: a scope that lacks the key sees the global value.
	if v, ok := got.Resolve("acme", "GITHUB_TOKEN"); !ok || v != "ghtok" {
		t.Errorf("fallback GITHUB_TOKEN = %q ok=%v", v, ok)
	}
}

func TestEnsureIdentity(t *testing.T) {
	s := NewStore()
	if _, ok := s.Identity(); ok {
		t.Fatal("fresh store should have no identity")
	}
	created, err := s.EnsureIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("first EnsureIdentity should report created")
	}
	priv, ok := s.Identity()
	if !ok || len(priv) != ed25519.PrivateKeySize {
		t.Fatalf("Identity after EnsureIdentity: ok=%v len=%d", ok, len(priv))
	}
	// Idempotent: a second call keeps the same key and reports not-created.
	first := append([]byte(nil), s.SenderPriv...)
	created2, err := s.EnsureIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if created2 {
		t.Error("second EnsureIdentity should report not created")
	}
	if !bytes.Equal(first, s.SenderPriv) {
		t.Error("EnsureIdentity must not replace an existing key")
	}
}

func TestIdentitySurvivesRoundTrip(t *testing.T) {
	h, key, _ := testHeader(t, "pw")
	in := sampleStore()
	if _, err := in.EnsureIdentity(); err != nil {
		t.Fatal(err)
	}
	data, err := Encrypt(key, h, in)
	if err != nil {
		t.Fatal(err)
	}
	h2, idx, ct, aad, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	// The signing key is encrypted payload, never the cleartext name index.
	for _, n := range idx.Global {
		if n == "sender_priv" || n == "SenderPriv" {
			t.Fatal("identity leaked into cleartext index")
		}
	}
	got, err := Decrypt(key, h2, ct, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.SenderPriv, in.SenderPriv) {
		t.Fatal("identity not preserved across encrypt/decrypt")
	}
}

func TestResolveFallbackAndMiss(t *testing.T) {
	s := sampleStore()
	if _, ok := s.Resolve("nonexistent-scope", "GITHUB_TOKEN"); !ok {
		t.Error("expected global fallback for unknown scope")
	}
	if _, ok := s.Resolve("acme", "NOPE"); ok {
		t.Error("expected miss for unknown key")
	}
	// A scoped key must not leak into another scope (no cross-scope fallback).
	if v, _ := s.Resolve("beta", "DATABASE_URL"); v == "postgres://acme" {
		t.Error("beta must not see acme's scoped value")
	}
}

func TestResolveChain(t *testing.T) {
	s := NewStore()
	s.SetGlobal("SHARED", "global-val")
	s.SetGlobal("ONLY_GLOBAL", "g")
	s.Set("parent", "SHARED", "parent-val")
	s.Set("parent", "FROM_PARENT", "p")
	s.Set("kid", "SHARED", "kid-val")

	// Most specific wins: kid > parent > global.
	if v, ok := s.ResolveChain([]string{"kid", "parent"}, "SHARED"); !ok || v != "kid-val" {
		t.Errorf("SHARED = %q,%v; want kid-val", v, ok)
	}
	// Falls through to the parent scope when the nearest lacks it.
	if v, ok := s.ResolveChain([]string{"kid", "parent"}, "FROM_PARENT"); !ok || v != "p" {
		t.Errorf("FROM_PARENT = %q,%v; want p", v, ok)
	}
	// Falls through the whole chain to global.
	if v, ok := s.ResolveChain([]string{"kid", "parent"}, "ONLY_GLOBAL"); !ok || v != "g" {
		t.Errorf("ONLY_GLOBAL = %q,%v; want g", v, ok)
	}
	// Total miss.
	if _, ok := s.ResolveChain([]string{"kid", "parent"}, "NOPE"); ok {
		t.Error("expected miss for unknown key")
	}
	// Empty scopes are skipped; resolves against global only.
	if v, ok := s.ResolveChain([]string{""}, "SHARED"); !ok || v != "global-val" {
		t.Errorf("empty-scope SHARED = %q,%v; want global-val", v, ok)
	}
	// A parent-only scope order does not see kid's value.
	if v, ok := s.ResolveChain([]string{"parent"}, "SHARED"); !ok || v != "parent-val" {
		t.Errorf("parent-only SHARED = %q,%v; want parent-val", v, ok)
	}
}

func TestRemovePrunesEmptyScope(t *testing.T) {
	s := NewStore()
	s.Set("solo", "ONLY", "x")
	if !s.Remove("solo", "ONLY") {
		t.Fatal("expected Remove to report existence")
	}
	if _, ok := s.Scopes["solo"]; ok {
		t.Error("empty scope should be pruned after removing its last key")
	}
	if s.Remove("solo", "ONLY") {
		t.Error("second Remove should report non-existence")
	}
}

func TestHeaderRoundTripPreservesFields(t *testing.T) {
	h, key, _ := testHeader(t, "pw")
	data, err := Encrypt(key, h, sampleStore())
	if err != nil {
		t.Fatal(err)
	}
	h2, _, _, _, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	if h2.Params != h.Params {
		t.Errorf("params = %+v, want %+v", h2.Params, h.Params)
	}
	if !bytes.Equal(h2.Salt, h.Salt) {
		t.Error("salt not preserved")
	}
	if !sameSlots(h2.Slots, h.Slots) {
		t.Error("slots not preserved")
	}
	if !bytes.Equal(h2.HMACSalt, h.HMACSalt) {
		t.Error("hmacSalt not preserved")
	}
	if h2.RekeyNeeded {
		t.Error("a fresh store must not be flagged re-key needed")
	}
	if bytes.Equal(h2.Nonce, make([]byte, nonceLen)) {
		t.Error("nonce should be non-zero after Encrypt")
	}
}

func TestNonceChangesPerEncrypt(t *testing.T) {
	h, key, _ := testHeader(t, "pw")
	d1, err := Encrypt(key, h, sampleStore())
	if err != nil {
		t.Fatal(err)
	}
	d2, err := Encrypt(key, h, sampleStore())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(d1, d2) {
		t.Error("two encryptions produced identical output; nonce not randomised")
	}
}

func TestTamperCiphertextFails(t *testing.T) {
	h, key, _ := testHeader(t, "pw")
	data, err := Encrypt(key, h, sampleStore())
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 0xFF
	h2, _, ct, aad, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(key, h2, ct, aad); err == nil {
		t.Fatal("expected decryption to fail on tampered ciphertext")
	}
}

func TestTamperHeaderFails(t *testing.T) {
	h, key, _ := testHeader(t, "pw")
	data, err := Encrypt(key, h, sampleStore())
	if err != nil {
		t.Fatal(err)
	}
	// Last byte of the Argon2 Time param: 1 -> 3, still in range, so only the
	// AEAD (header as additional data) can catch it.
	data[8] ^= 0x02
	h2, _, ct, aad, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(key, h2, ct, aad); err == nil {
		t.Fatal("expected decryption to fail on tampered header (AAD)")
	}
}

func TestTamperIndexFails(t *testing.T) {
	h, key, _ := testHeader(t, "pw")
	data, err := Encrypt(key, h, sampleStore())
	if err != nil {
		t.Fatal(err)
	}
	// Flip a byte inside the cleartext index (a scope/name character). The index
	// is authenticated as AAD, so decryption must fail.
	i := bytes.IndexByte(data, 'G') // 'G' from "GITHUB_TOKEN" in the JSON index
	if i < 0 {
		t.Fatal("could not locate index bytes to tamper")
	}
	data[i] ^= 0xFF
	h2, _, ct, aad, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(key, h2, ct, aad); err == nil {
		t.Fatal("expected decryption to fail on tampered index (AAD)")
	}
}

func TestWrongPassphraseFails(t *testing.T) {
	h, key, hk := testHeader(t, "right")
	data, err := Encrypt(key, h, sampleStore())
	if err != nil {
		t.Fatal(err)
	}
	h2, _, ct, aad, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, err := DeriveKey([]byte("wrong"), hk, h2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(wrongKey, h2, ct, aad); err == nil {
		t.Fatal("expected decryption to fail with wrong passphrase")
	}
}

func TestWrongHardwareKeyFails(t *testing.T) {
	h, key, _ := testHeader(t, "pw")
	data, err := Encrypt(key, h, sampleStore())
	if err != nil {
		t.Fatal(err)
	}
	h2, _, ct, aad, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	otherHK := make([]byte, 32)
	otherHK[0] = 1
	wrongKey, err := DeriveKey([]byte("pw"), otherHK, h2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(wrongKey, h2, ct, aad); err == nil {
		t.Fatal("expected decryption to fail with the wrong hardware key")
	}
}

func TestDeriveKeySplitMatches(t *testing.T) {
	h, err := NewHeader(testParams)
	if err != nil {
		t.Fatal(err)
	}
	hk := make([]byte, 32)
	hk[3] = 9

	whole, err := DeriveKey([]byte("pw"), hk, h)
	if err != nil {
		t.Fatal(err)
	}
	passKey := DerivePassKey([]byte("pw"), h)
	split, err := CombineKey(passKey, hk)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(whole, split) {
		t.Error("DeriveKey and CombineKey(DerivePassKey(...)) disagree")
	}
}

func TestParseErrors(t *testing.T) {
	if _, _, _, _, err := ParseHeader([]byte("XXXX....")); err != ErrBadMagic {
		t.Errorf("bad magic: got %v, want ErrBadMagic", err)
	}
	if _, _, _, _, err := ParseHeader([]byte("WS")); err != ErrTruncated {
		t.Errorf("short: got %v, want ErrTruncated", err)
	}
	bad := append(append([]byte{}, magic[:]...), 0xFF) // unsupported version
	if _, _, _, _, err := ParseHeader(bad); !errors.Is(err, ErrBadVersion) {
		t.Errorf("expected ErrBadVersion, got %v", err)
	}
}

// Argon2id params come from the file and are used before the AEAD can reject a
// tampered header, so ParseHeader must refuse values that would panic or
// exhaust memory in argon2.IDKey.
func TestParseHeaderRejectsBadParams(t *testing.T) {
	cases := []struct {
		name   string
		params Params
	}{
		{"zero time", Params{Time: 0, Memory: 64 * 1024, Threads: 4}},
		{"zero threads", Params{Time: 3, Memory: 64 * 1024, Threads: 0}},
		{"memory below 8 KiB per thread", Params{Time: 3, Memory: 8*4 - 1, Threads: 4}},
		{"memory above cap", Params{Time: 3, Memory: maxArgonMemory + 1, Threads: 4}},
		{"time above cap", Params{Time: maxArgonTime + 1, Memory: 64 * 1024, Threads: 4}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, _ := newTestHeader(t, c.params, newFakeKey(t, "primary"))
			data, err := Encrypt(bytes.Repeat([]byte{1}, 32), h, NewStore())
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, _, err := ParseHeader(data); !errors.Is(err, ErrBadParams) {
				t.Fatalf("got %v, want ErrBadParams", err)
			}
		})
	}

	// The defaults, and the cheap params the tests use, stay valid.
	for _, p := range []Params{DefaultParams(), testParams} {
		h, _ := newTestHeader(t, p, newFakeKey(t, "primary"))
		data, err := Encrypt(bytes.Repeat([]byte{1}, 32), h, NewStore())
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, err := ParseHeader(data); err != nil {
			t.Errorf("params %+v rejected: %v", p, err)
		}
	}
}

func TestCheck(t *testing.T) {
	h, key, hk := testHeader(t, "pw")
	data, err := Encrypt(key, h, sampleStore())
	if err != nil {
		t.Fatal(err)
	}
	ph, _, ct, aad, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(key, ph, ct, aad); err != nil {
		t.Errorf("right key: %v", err)
	}
	wrong, err := DeriveKey([]byte("not pw"), hk, ph)
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(wrong, ph, ct, aad); !errors.Is(err, ErrDecrypt) {
		t.Errorf("wrong key: got %v, want ErrDecrypt", err)
	}
}

func TestValidLabel(t *testing.T) {
	cases := map[string]bool{
		"primary":                           true,
		"yubikey-5c.backup_2":               true,
		"A":                                 true,
		"":                                  false,
		"has space":                         false,
		"slash/no":                          false,
		"ünicode":                           false,
		"x23456789012345678901234567890123": false, // 33 chars
		"x2345678901234567890123456789012":  true,  // 32 chars
	}
	for label, want := range cases {
		if got := ValidLabel(label); got != want {
			t.Errorf("ValidLabel(%q) = %v, want %v", label, got, want)
		}
	}
}

func TestEverySlotUnwrapsTheSameHardwareKey(t *testing.T) {
	a, b := newFakeKey(t, "a"), newFakeKey(t, "b")
	h, hk := newTestHeader(t, testParams, a, b)
	key, err := DeriveKey([]byte("pw"), hk, h)
	if err != nil {
		t.Fatal(err)
	}
	data, err := Encrypt(key, h, sampleStore())
	if err != nil {
		t.Fatal(err)
	}
	ph, _, ct, aad, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	if got := ph.Labels(); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("labels = %v", got)
	}
	for i, k := range []fakeKey{a, b} {
		got, err := UnwrapHardwareKey(ph, i, k.hmacOut)
		if err != nil {
			t.Fatalf("slot %d: %v", i, err)
		}
		if !bytes.Equal(got, hk) {
			t.Fatalf("slot %d unwrapped a different hardware key", i)
		}
		// Each key's touch, plus the passphrase, opens the store.
		k2, err := DeriveKey([]byte("pw"), got, ph)
		if err != nil {
			t.Fatal(err)
		}
		if err := Check(k2, ph, ct, aad); err != nil {
			t.Fatalf("slot %d: %v", i, err)
		}
	}
}

func TestUnwrapNeedsTheRightTouch(t *testing.T) {
	a, b := newFakeKey(t, "a"), newFakeKey(t, "b")
	h, _ := newTestHeader(t, testParams, a, b)
	// b's touch does not open a's slot.
	if _, err := UnwrapHardwareKey(h, 0, b.hmacOut); !errors.Is(err, ErrDecrypt) {
		t.Errorf("wrong key's touch: got %v, want ErrDecrypt", err)
	}
	if _, err := UnwrapHardwareKey(h, 2, a.hmacOut); !errors.Is(err, ErrBadSlots) {
		t.Errorf("out of range slot: got %v, want ErrBadSlots", err)
	}
}

// A slot's wrap is bound to its credential id: moving a wrap to another
// credential makes it fail rather than silently unwrap.
func TestSlotWrapIsBoundToCredential(t *testing.T) {
	a := newFakeKey(t, "a")
	h, _ := newTestHeader(t, testParams, a)
	h.Slots[0].CredID = randBytes(t, 64)
	if _, err := UnwrapHardwareKey(h, 0, a.hmacOut); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v, want ErrDecrypt", err)
	}
}

func TestAddSlotValidation(t *testing.T) {
	a := newFakeKey(t, "a")
	h, hk := newTestHeader(t, testParams, a)

	if err := h.AddSlot("bad label", randBytes(t, 8), randBytes(t, 32), hk); !errors.Is(err, ErrBadLabel) {
		t.Errorf("bad label: got %v", err)
	}
	if err := h.AddSlot("a", randBytes(t, 8), randBytes(t, 32), hk); !errors.Is(err, ErrDuplicateLabel) {
		t.Errorf("duplicate label: got %v", err)
	}
	if err := h.AddSlot("b", a.cred, randBytes(t, 32), hk); !errors.Is(err, ErrDuplicateCred) {
		t.Errorf("duplicate credential: got %v", err)
	}
	if err := h.AddSlot("b", nil, randBytes(t, 32), hk); !errors.Is(err, ErrBadSlots) {
		t.Errorf("empty credential: got %v", err)
	}
	if err := h.AddSlot("b", randBytes(t, 8), randBytes(t, 32), hk[:16]); err == nil {
		t.Error("short hardware key accepted")
	}
	for i := len(h.Slots); i < MaxSlots; i++ {
		if err := h.AddSlot(fmt.Sprintf("k%d", i), randBytes(t, 8), randBytes(t, 32), hk); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.AddSlot("one-too-many", randBytes(t, 8), randBytes(t, 32), hk); !errors.Is(err, ErrTooManySlots) {
		t.Errorf("past MaxSlots: got %v", err)
	}
	if len(h.Slots) != MaxSlots {
		t.Errorf("slots = %d, want %d", len(h.Slots), MaxSlots)
	}
}

func TestEncryptRefusesAStoreWithNoKeys(t *testing.T) {
	h, err := NewHeader(testParams)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Encrypt(bytes.Repeat([]byte{1}, 32), h, NewStore()); !errors.Is(err, ErrBadSlots) {
		t.Fatalf("got %v, want ErrBadSlots", err)
	}
}

func TestRekeyNeededFlagRoundTripsAndIsAuthenticated(t *testing.T) {
	h, key, _ := testHeader(t, "pw")
	h.RekeyNeeded = true
	data, err := Encrypt(key, h, sampleStore())
	if err != nil {
		t.Fatal(err)
	}
	ph, _, _, _, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	if !ph.RekeyNeeded {
		t.Fatal("RekeyNeeded flag lost")
	}

	// Clearing the flag on disk without the master key must break decryption.
	data[flagsOffset] &^= flagRekeyNeeded
	ph, _, ct, aad, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	if ph.RekeyNeeded {
		t.Fatal("expected the tampered flag to read as cleared")
	}
	if err := Check(key, ph, ct, aad); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("tampered flag: got %v, want ErrDecrypt", err)
	}
}

func TestTamperSlotFails(t *testing.T) {
	h, key, _ := testHeader(t, "pw")
	data, err := Encrypt(key, h, sampleStore())
	if err != nil {
		t.Fatal(err)
	}
	// Rename the slot "primary" -> "Primary": still a valid label, so only the
	// AEAD can catch it.
	i := bytes.Index(data, []byte("primary"))
	if i < 0 {
		t.Fatal("label not found")
	}
	data[i] = 'P'
	ph, _, ct, aad, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(key, ph, ct, aad); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v, want ErrDecrypt", err)
	}
}

// Byte offsets into a version 2 header: magic(4) version(1) argon(9) salt(16).
const (
	flagsOffset     = 4 + 1 + 9 + saltLen
	slotCountOffset = flagsOffset + 1 + hmacSaltLen
)

func TestParseHeaderRejectsBadFlagsAndSlots(t *testing.T) {
	h, key, _ := testHeader(t, "pw")
	good, err := Encrypt(key, h, sampleStore())
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(f func(b []byte)) []byte {
		b := bytes.Clone(good)
		f(b)
		return b
	}
	cases := []struct {
		name string
		data []byte
	}{
		{"unknown flag", mutate(func(b []byte) { b[flagsOffset] |= 0x80 })},
		{"zero slots", mutate(func(b []byte) { b[slotCountOffset] = 0 })},
		{"too many slots", mutate(func(b []byte) { b[slotCountOffset] = MaxSlots + 1 })},
		{"bad label", mutate(func(b []byte) { b[slotCountOffset+2] = ' ' })},
		{"truncated", good[:slotCountOffset+10]},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, _, _, _, err := ParseHeader(c.data); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
	if _, _, _, _, err := ParseHeader(good); err != nil {
		t.Fatalf("unmodified envelope: %v", err)
	}
}

func TestParseHeaderRejectsDuplicateSlots(t *testing.T) {
	a := newFakeKey(t, "a")
	h, hk := newTestHeader(t, testParams, a, newFakeKey(t, "b"))
	h.Slots[1].CredID = bytes.Clone(a.cred) // bypasses AddSlot's check
	key, err := DeriveKey([]byte("pw"), hk, h)
	if err != nil {
		t.Fatal(err)
	}
	data, err := Encrypt(key, h, NewStore())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := ParseHeader(data); !errors.Is(err, ErrBadSlots) {
		t.Fatalf("got %v, want ErrBadSlots", err)
	}
}

func TestSlotsRefuseUnusableHMAC(t *testing.T) {
	h, hk := newTestHeader(t, testParams)
	cases := map[string][]byte{
		"empty":     nil,
		"short":     randBytes(t, 16),
		"long":      randBytes(t, 64),
		"all zeros": make([]byte, 32),
	}
	for name, out := range cases {
		t.Run(name, func(t *testing.T) {
			hh := h.clone()
			if err := hh.AddSlot("k", randBytes(t, 8), out, hk); !errors.Is(err, ErrBadHMAC) {
				t.Errorf("AddSlot: got %v, want ErrBadHMAC", err)
			}
		})
	}
	good := randBytes(t, 32)
	if err := h.AddSlot("k", randBytes(t, 8), good, hk); err != nil {
		t.Fatal(err)
	}
	if _, err := UnwrapHardwareKey(h, 0, make([]byte, 32)); !errors.Is(err, ErrBadHMAC) {
		t.Errorf("UnwrapHardwareKey: got %v, want ErrBadHMAC", err)
	}
}

// FuzzParseHeader: ParseHeader reads untrusted bytes before any AEAD check, so
// it must never panic, whatever the input.
func FuzzParseHeader(f *testing.F) {
	seed := fuzzSeed(f)
	f.Add(seed)
	f.Add(seed[:slotCountOffset+1])
	f.Add([]byte("WSEC\x02"))
	f.Fuzz(func(t *testing.T, data []byte) {
		h, _, _, _, err := ParseHeader(data)
		if err != nil {
			return
		}
		if len(h.Slots) == 0 || len(h.Slots) > MaxSlots {
			t.Fatalf("parsed %d slots", len(h.Slots))
		}
	})
}

// fuzzSeed is a valid two-key envelope.
func fuzzSeed(f *testing.F) []byte {
	h, err := NewHeader(testParams)
	if err != nil {
		f.Fatal(err)
	}
	hk, err := NewHardwareKey()
	if err != nil {
		f.Fatal(err)
	}
	for i, l := range []string{"a", "b"} {
		if err := h.AddSlot(l, []byte{byte(i + 1), 2, 3}, bytes.Repeat([]byte{byte(i + 1)}, 32), hk); err != nil {
			f.Fatal(err)
		}
	}
	data, err := Encrypt(bytes.Repeat([]byte{7}, 32), h, sampleStore())
	if err != nil {
		f.Fatal(err)
	}
	return data
}
