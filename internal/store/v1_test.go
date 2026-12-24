package store

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// sealV1 writes a version 1 envelope, the way the previous release did, for
// the fake key k.
func sealV1(t *testing.T, pass string, k fakeKey, s *Store) []byte {
	t.Helper()
	salt, hmacSalt, nonce := randBytes(t, saltLen), randBytes(t, hmacSaltLen), randBytes(t, nonceLen)
	var b bytes.Buffer
	b.Write(magic[:])
	b.WriteByte(versionV1)
	_ = binary.Write(&b, binary.BigEndian, testParams.Time)
	_ = binary.Write(&b, binary.BigEndian, testParams.Memory)
	b.WriteByte(testParams.Threads)
	b.Write(salt)
	_ = binary.Write(&b, binary.BigEndian, uint16(len(k.cred)))
	b.Write(k.cred)
	b.Write(hmacSalt)
	b.Write(nonce)
	idx, err := json.Marshal(s.Index())
	if err != nil {
		t.Fatal(err)
	}
	_ = binary.Write(&b, binary.BigEndian, uint32(len(idx)))
	b.Write(idx)
	aad := bytes.Clone(b.Bytes())

	passKey := stretch([]byte(pass), testParams, salt)
	key, err := combineKeyV1(passKey, k.hmacOut)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return append(aad, aead.Seal(nil, nonce, plaintext, aad)...)
}

func v1Fixture(t *testing.T) (data []byte, k fakeKey, passKey []byte, want *Store) {
	t.Helper()
	k = newFakeKey(t, "primary")
	want = sampleStore()
	if _, err := want.EnsureIdentity(); err != nil {
		t.Fatal(err)
	}
	data = sealV1(t, "pw", k, want)
	h, _, _, err := ParseV1Header(data)
	if err != nil {
		t.Fatal(err)
	}
	return data, k, h.DerivePassKey([]byte("pw")), want
}

func TestParseHeaderSendsV1StoresToMigrate(t *testing.T) {
	data, _, _, _ := v1Fixture(t)
	if _, _, _, _, err := ParseHeader(data); !errors.Is(err, ErrNeedsMigration) {
		t.Fatalf("got %v, want ErrNeedsMigration", err)
	}
}

func TestParseV1HeaderRejectsV2(t *testing.T) {
	f := newFixture(t, "pw")
	if _, _, _, err := ParseV1Header(f.data); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("got %v, want ErrBadVersion", err)
	}
}

func TestMigrateKeepsContentsPassphraseAndKey(t *testing.T) {
	data, k, passKey, want := v1Fixture(t)
	out, err := Migrate(data, passKey, k.hmacOut, "primary")
	if err != nil {
		t.Fatal(err)
	}
	// Same passphrase, same YubiKey (same credential and hmac salt).
	got, err := openWithTouch(t, out, "pw", k)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("contents changed:\n got  %+v\n want %+v", got, want)
	}
	v1, _, _, _ := ParseV1Header(data)
	h := mustParse(t, out)
	if !bytes.Equal(h.Slots[0].CredID, v1.CredID) || !bytes.Equal(h.HMACSalt, v1.HMACSalt) {
		t.Error("migration must keep the v1 credential and hmac salt so the same touch works")
	}
	if h.Params != v1.Params || !bytes.Equal(h.Salt, v1.Salt) {
		t.Error("migration must keep the passphrase KDF")
	}
	if h.RekeyNeeded || len(h.Slots) != 1 {
		t.Errorf("migrated header: %d slots, rekey=%v", len(h.Slots), h.RekeyNeeded)
	}
}

func TestMigrateRefusesWrongFactors(t *testing.T) {
	data, k, passKey, _ := v1Fixture(t)
	if _, err := Migrate(data, passKey, randBytes(t, 32), "primary"); !errors.Is(err, ErrDecrypt) {
		t.Errorf("wrong touch: got %v, want ErrDecrypt", err)
	}
	wrong := bytes.Clone(passKey)
	wrong[0] ^= 1
	if _, err := Migrate(data, wrong, k.hmacOut, "primary"); !errors.Is(err, ErrDecrypt) {
		t.Errorf("wrong passphrase: got %v, want ErrDecrypt", err)
	}
	if _, err := Migrate(data, passKey, k.hmacOut, "not ok"); !errors.Is(err, ErrBadLabel) {
		t.Errorf("bad label: got %v, want ErrBadLabel", err)
	}
}

func TestMigrateRefusesV2(t *testing.T) {
	f := newFixture(t, "pw")
	if _, err := Migrate(f.data, f.passKey, f.keys[0].hmacOut, "primary"); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("got %v, want ErrBadVersion", err)
	}
}

// testdata/v1-store.bin was written by the last version 1 release's own code
// (passphrase "golden-pass", a fake YubiKey answering 32 bytes of 0x5a for
// credential "golden-v1-credential"), so migration is tested against real old
// bytes, not only against sealV1's re-implementation of the format.
func TestMigrateRealV1Store(t *testing.T) {
	data, err := os.ReadFile("testdata/v1-store.bin")
	if err != nil {
		t.Fatal(err)
	}
	v1, _, _, err := ParseV1Header(data)
	if err != nil {
		t.Fatal(err)
	}
	k := fakeKey{label: "primary", cred: []byte("golden-v1-credential"), hmacOut: bytes.Repeat([]byte{0x5a}, 32)}
	if !bytes.Equal(v1.CredID, k.cred) {
		t.Fatalf("credential = %q", v1.CredID)
	}
	out, err := Migrate(data, v1.DerivePassKey([]byte("golden-pass")), k.hmacOut, "primary")
	if err != nil {
		t.Fatal(err)
	}
	got, err := openWithTouch(t, out, "golden-pass", k)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := got.Resolve("", "API_KEY"); v != "global-value" {
		t.Errorf("API_KEY = %q", v)
	}
	if v, _ := got.Resolve("proj", "DB_URL"); v != "postgres://example" {
		t.Errorf("proj DB_URL = %q", v)
	}
	if _, ok := got.Identity(); !ok {
		t.Error("exchange identity lost in migration")
	}
}

// FuzzParseV1Header: like ParseHeader, it reads untrusted bytes first.
func FuzzParseV1Header(f *testing.F) {
	if data, err := os.ReadFile("testdata/v1-store.bin"); err == nil {
		f.Add(data)
	}
	f.Add([]byte("WSEC\x01"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _, _ = ParseV1Header(data)
	})
}
