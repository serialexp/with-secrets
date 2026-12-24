package main

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"with-secrets/internal/fido"
	"with-secrets/internal/store"
)

// multiKeyHeader returns a header with the given labels registered; the key
// labelled labels[i] answers a touch with testHMAC(byte(i+1)) and holds credential
// "cred-<label>".
func multiKeyHeader(t *testing.T, labels ...string) (store.Header, []byte) {
	t.Helper()
	h, err := store.NewHeader(testParams)
	if err != nil {
		t.Fatal(err)
	}
	hk, err := store.NewHardwareKey()
	if err != nil {
		t.Fatal(err)
	}
	for i, l := range labels {
		if err := h.AddSlot(l, []byte("cred-"+l), testHMAC(byte(i+1)), hk); err != nil {
			t.Fatal(err)
		}
	}
	return h, hk
}

func TestCheckAddLabel(t *testing.T) {
	h, _ := multiKeyHeader(t, "primary")
	full, _ := multiKeyHeader(t, func() []string {
		var ls []string
		for i := 0; i < store.MaxSlots; i++ {
			ls = append(ls, fmt.Sprintf("k%d", i))
		}
		return ls
	}()...)
	cases := []struct {
		name  string
		h     store.Header
		label string
		want  error // nil means accepted; otherwise errors.Is, or any error if errAny
	}{
		{"fresh label", h, "backup", nil},
		{"bad label", h, "has space", store.ErrBadLabel},
		{"empty label", h, "", store.ErrBadLabel},
		{"taken", h, "primary", errAny},
		{"full", full, "one-more", store.ErrTooManySlots},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			checkErr(t, checkAddLabel(c.h, c.label), c.want)
		})
	}
}

func TestCheckRemoveLabel(t *testing.T) {
	two, _ := multiKeyHeader(t, "primary", "backup")
	one, _ := multiKeyHeader(t, "primary")
	cases := []struct {
		name  string
		h     store.Header
		label string
		want  error
	}{
		{"registered", two, "backup", nil},
		{"unknown", two, "spare", errAny},
		{"last key", one, "primary", errAny},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			checkErr(t, checkRemoveLabel(c.h, c.label), c.want)
		})
	}
}

func TestParseKeyRmArgs(t *testing.T) {
	cases := []struct {
		args       []string
		wantLabel  string
		wantChoice rekeyChoice
		wantErr    bool
	}{
		{[]string{"old"}, "old", rekeyAsk, false},
		{[]string{"old", "--rekey"}, "old", rekeyYes, false},
		{[]string{"--no-rekey", "old"}, "old", rekeyNo, false},
		{[]string{"--rekey", "--rekey", "old"}, "old", rekeyYes, false},
		{[]string{"old", "--rekey", "--no-rekey"}, "", 0, true},
		{[]string{"--no-rekey", "--rekey", "old"}, "", 0, true},
		{[]string{}, "", 0, true},
		{[]string{"a", "b"}, "", 0, true},
		{[]string{"old", "--force"}, "", 0, true},
	}
	for _, c := range cases {
		t.Run(strings.Join(c.args, " "), func(t *testing.T) {
			label, choice, err := parseKeyRmArgs(c.args)
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, c.wantErr)
			}
			if err == nil && (label != c.wantLabel || choice != c.wantChoice) {
				t.Errorf("got (%q, %v), want (%q, %v)", label, choice, c.wantLabel, c.wantChoice)
			}
		})
	}
}

func TestRemainingLabels(t *testing.T) {
	h, _ := multiKeyHeader(t, "a", "b", "c")
	if got := strings.Join(remainingLabels(h, "b"), ","); got != "a,c" {
		t.Errorf("remainingLabels = %q, want a,c", got)
	}
}

func TestPrintKeys(t *testing.T) {
	h, _ := multiKeyHeader(t, "primary", "backup")
	var buf bytes.Buffer
	printKeys(&buf, h)
	out := buf.String()
	if !strings.Contains(out, "  primary\n") || !strings.Contains(out, "  backup\n") {
		t.Errorf("labels missing:\n%s", out)
	}
	if strings.Contains(out, "Re-key needed") {
		t.Errorf("re-key notice shown for a clean store:\n%s", out)
	}
	h.RekeyNeeded = true
	buf.Reset()
	printKeys(&buf, h)
	if !strings.Contains(buf.String(), "Re-key needed") {
		t.Errorf("re-key notice missing:\n%s", buf.String())
	}
}

func TestTouchPrompt(t *testing.T) {
	one, _ := multiKeyHeader(t, "primary")
	two, _ := multiKeyHeader(t, "primary", "backup")
	cases := []struct {
		name     string
		h        store.Header
		slots    []int
		match    int
		existing bool
		want     string
	}{
		{"single key", one, []int{0}, 0, false, "Touch your YubiKey…"},
		{"named", two, []int{0, 1}, 1, false, `Touch YubiKey "backup"…`},
		{"subset", two, []int{1}, 0, false, `Touch YubiKey "backup"…`},
		{"unidentified", two, []int{0, 1}, -1, false, "Touch your YubiKey…"},
		{"adding: single existing key", one, []int{0}, 0, true, `Touch your existing YubiKey "primary"…`},
		{"adding: one of several", two, []int{0, 1}, 1, true, `Touch your existing YubiKey "backup"…`},
		{"adding: unidentified", one, []int{0}, -1, true, "Touch your existing YubiKey…"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := touchPrompt(c.h, c.slots, c.match, c.existing); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// rekeyFixture writes a store with keys a, b and c registered and returns it
// unlocked as if by a touch on the key labelled unlockedBy.
func rekeyFixture(t *testing.T, unlockedBy string) (*unlocked, map[string][]byte) {
	t.Helper()
	labels := []string{"a", "b", "c"}
	h, hk := multiKeyHeader(t, labels...)
	outs := map[string][]byte{}
	for i, l := range labels {
		outs["cred-"+l] = testHMAC(byte(i + 1))
	}
	passKey := store.DerivePassKey([]byte("pass"), h)
	key, err := store.CombineKey(passKey, hk)
	if err != nil {
		t.Fatal(err)
	}
	data, err := store.Encrypt(key, h, store.NewStore())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "store.wsec")
	if err := commitStore(path, nil, data); err != nil {
		t.Fatal(err)
	}
	f, err := readStoreAt(path)
	if err != nil {
		t.Fatal(err)
	}
	i := f.h.SlotIndex(unlockedBy)
	return &unlocked{
		f:       f,
		passKey: passKey,
		hk:      hk,
		touch:   touched{slot: i, hmacOut: bytes.Clone(outs["cred-"+unlockedBy])},
	}, outs
}

// fakeTouch answers like the YubiKeys in outs, recording which were touched.
func fakeTouch(outs map[string][]byte, touchedLabels *[]string) func(store.Header, int) (touched, error) {
	return func(h store.Header, i int) (touched, error) {
		*touchedLabels = append(*touchedLabels, h.Slots[i].Label)
		return touched{slot: i, hmacOut: bytes.Clone(outs[string(h.Slots[i].CredID)])}, nil
	}
}

func TestRekeyWithReusesTheUnlockTouch(t *testing.T) {
	u, outs := rekeyFixture(t, "b")
	var got []string
	out, err := rekeyWith(u.f.raw, u, fakeTouch(outs, &got))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "a,c" {
		t.Errorf("touched %v, want a and c only (b unlocked the store)", got)
	}
	h, _, _, _, err := store.ParseHeader(out)
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range h.Slots {
		hk, err := store.UnwrapHardwareKey(h, i, outs[string(s.CredID)])
		if err != nil {
			t.Fatalf("slot %q doesn't unwrap after re-key: %v", s.Label, err)
		}
		if bytes.Equal(hk, u.hk) {
			t.Errorf("slot %q still wraps the old hardware key", s.Label)
		}
	}
}

// After a removal the remaining slots shift; the reused touch must follow its
// credential, not its old index.
func TestRekeyWithAfterRemovalMatchesByCredential(t *testing.T) {
	u, outs := rekeyFixture(t, "c")
	removed, err := store.RemoveKey(u.f.raw, u.passKey, u.hk, "a")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	out, err := rekeyWith(removed, u, fakeTouch(outs, &got))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "b" {
		t.Errorf("touched %v, want b only", got)
	}
	h, _, _, _, err := store.ParseHeader(out)
	if err != nil {
		t.Fatal(err)
	}
	if h.RekeyNeeded {
		t.Error("re-key left the re-key-needed flag set")
	}
	if strings.Join(h.Labels(), ",") != "b,c" {
		t.Errorf("labels = %v, want b,c", h.Labels())
	}
}

func TestRekeyWithStopsWhenATouchFails(t *testing.T) {
	u, _ := rekeyFixture(t, "a")
	giveUp := errors.New("gave up")
	_, err := rekeyWith(u.f.raw, u, func(h store.Header, i int) (touched, error) {
		return touched{}, giveUp
	})
	if !errors.Is(err, giveUp) {
		t.Fatalf("got %v, want the touch error", err)
	}
}

// errAny marks a case that expects some error, of no particular kind.
var errAny = errors.New("any error")

func checkErr(t *testing.T, err, want error) {
	t.Helper()
	switch {
	case want == nil:
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	case want == errAny:
		if err == nil {
			t.Fatal("expected an error")
		}
	case !errors.Is(err, want):
		t.Fatalf("got %v, want %v", err, want)
	}
}

func TestEnrollReconnectMessage(t *testing.T) {
	adding := enrollReconnectMessage(fido.ErrNoNewDevice, true)
	if !strings.HasPrefix(adding, "Now plug in the new YubiKey") {
		t.Errorf("adding, no new key: %q", adding)
	}
	if got := enrollReconnectMessage(fido.ErrNoDevice, true); got != reconnectMessage(fido.ErrNoDevice) {
		t.Errorf("adding, no device: %q", got)
	}
	if got := enrollReconnectMessage(fido.ErrSeveralNewDevices, true); got != reconnectMessage(fido.ErrSeveralNewDevices) {
		t.Errorf("adding, several new: %q", got)
	}
	if got := enrollReconnectMessage(fido.ErrNoDevice, false); got != reconnectMessage(fido.ErrNoDevice) {
		t.Errorf("init, no device: %q", got)
	}
}
