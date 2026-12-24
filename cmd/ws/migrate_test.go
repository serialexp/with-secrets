package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.wsec.v1.bak")
	if err := writeBackup(path, []byte("old store")); err != nil {
		t.Fatal(err)
	}
	if got := readTestFile(t, path); !bytes.Equal(got, []byte("old store")) {
		t.Errorf("backup = %q", got)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("backup mode = %o, want 600", perm)
	}
	err = writeBackup(path, []byte("other"))
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("second backup: got %v, want an already-exists error", err)
	}
	if got := readTestFile(t, path); !bytes.Equal(got, []byte("old store")) {
		t.Error("an existing backup was overwritten")
	}
}

func TestWriteBackupRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	writeTestFile(t, target, []byte("keep"))
	path := filepath.Join(dir, "store.wsec.v1.bak")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if err := writeBackup(path, []byte("x")); err == nil {
		t.Fatal("writeBackup wrote through a symlink")
	}
	if got := readTestFile(t, target); !bytes.Equal(got, []byte("keep")) {
		t.Error("symlink target changed")
	}
}
