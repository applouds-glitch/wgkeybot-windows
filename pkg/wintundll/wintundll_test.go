package wintundll

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakePE is the smallest image debug/pe reads: a DOS header pointing at a PE
// signature and a file header with no sections.
func fakePE(machine uint16) []byte {
	const peOff = 0x80 // past the 96-byte DOS header debug/pe reads
	b := make([]byte, peOff+4+20)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[0x3c:], peOff)
	copy(b[peOff:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(b[peOff+4:], machine)
	return b
}

func TestMissingIsWritten(t *testing.T) {
	dir := t.TempDir()
	carried := fakePE(pe.IMAGE_FILE_MACHINE_AMD64)
	restored, err := ensureIn(dir, carried, "amd64")
	if err != nil || restored != "missing" {
		t.Fatalf("ensureIn = %q, %v; want missing, nil", restored, err)
	}
	got, err := os.ReadFile(filepath.Join(dir, fileName))
	if err != nil || !bytes.Equal(got, carried) {
		t.Fatalf("wintun.dll on disk = %d bytes, %v; want the carried copy", len(got), err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "wintun-*.tmp")); len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}
}

func TestFittingDLLIsLeftAlone(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, fileName)
	// Same architecture, other bytes: a wintun.dll the user put there.
	own := append(fakePE(pe.IMAGE_FILE_MACHINE_I386), "user's build"...)
	if err := os.WriteFile(path, own, 0o644); err != nil {
		t.Fatal(err)
	}
	restored, err := ensureIn(dir, fakePE(pe.IMAGE_FILE_MACHINE_I386), "386")
	if err != nil || restored != "" {
		t.Fatalf("ensureIn = %q, %v; want nothing written", restored, err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, own) {
		t.Fatal("a wintun.dll of the right architecture was overwritten")
	}
}

func TestWrongArchitectureIsReplaced(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, fileName)
	if err := os.WriteFile(path, fakePE(pe.IMAGE_FILE_MACHINE_I386), 0o644); err != nil {
		t.Fatal(err)
	}
	carried := fakePE(pe.IMAGE_FILE_MACHINE_AMD64)
	restored, err := ensureIn(dir, carried, "amd64")
	if err != nil || !strings.Contains(restored, "another architecture") {
		t.Fatalf("ensureIn = %q, %v; want the x86 DLL replaced", restored, err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, carried) {
		t.Fatal("wintun.dll still holds the x86 DLL")
	}
}

func TestNotADLLIsReplaced(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, fileName)
	if err := os.WriteFile(path, []byte("<html>404</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	restored, err := ensureIn(dir, fakePE(pe.IMAGE_FILE_MACHINE_AMD64), "amd64")
	if err != nil || restored != "not a DLL" {
		t.Fatalf("ensureIn = %q, %v; want the file replaced", restored, err)
	}
}

func TestWithoutCarriedCopyTheUserIsTold(t *testing.T) {
	dir := t.TempDir()
	_, err := ensureIn(dir, nil, "amd64")
	if err == nil || !strings.Contains(err.Error(), "нет wintun.dll") || !strings.Contains(err.Error(), dir) {
		t.Fatalf("missing DLL, no carried copy: err = %v; want what to do and the folder", err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, fileName)); !os.IsNotExist(statErr) {
		t.Fatal("a file was written without a carried copy")
	}

	if err := os.WriteFile(filepath.Join(dir, fileName), fakePE(pe.IMAGE_FILE_MACHINE_I386), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureIn(dir, nil, "amd64"); err == nil || !strings.Contains(err.Error(), "не подходит") {
		t.Fatalf("x86 DLL, no carried copy: err = %v; want it named unfit", err)
	}
}

func TestCarriedCopyOfAnotherArchitectureIsNotWritten(t *testing.T) {
	dir := t.TempDir()
	if _, err := ensureIn(dir, fakePE(pe.IMAGE_FILE_MACHINE_I386), "amd64"); err == nil {
		t.Fatal("an x86 copy was accepted for an amd64 build")
	}
	if _, statErr := os.Stat(filepath.Join(dir, fileName)); !os.IsNotExist(statErr) {
		t.Fatal("an x86 copy was written for an amd64 build")
	}
}

// TestEmbeddedCopyFitsThisBuild guards release builds: the DLL release.yml
// embedded must be the one this architecture loads.
func TestEmbeddedCopyFitsThisBuild(t *testing.T) {
	data, err := fs.ReadFile(embedded, "dll/"+fileName)
	if err != nil {
		t.Skip("this build carries no wintun.dll")
	}
	m, err := dataMachine(data)
	if err != nil {
		t.Fatalf("embedded wintun.dll: %v", err)
	}
	if want := machines[runtime.GOARCH]; m != want {
		t.Fatalf("embedded wintun.dll is PE machine %#x, %s needs %#x", m, runtime.GOARCH, want)
	}
}
