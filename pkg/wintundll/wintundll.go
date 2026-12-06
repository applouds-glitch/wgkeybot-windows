// Package wintundll keeps wintun.dll next to wgkeybot.exe.
//
// wintun-go loads the DLL only from the exe's own folder and System32
// (LOAD_LIBRARY_SEARCH_APPLICATION_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32), so an exe
// started without it cannot create its adapter: "Error loading wintun.dll DLL:
// Unable to load library: The specified module could not be found". That is
// what happens when the exe is run straight from the zip in Explorer (it
// extracts only the file it runs, into a temporary folder) or copied somewhere
// on its own. A release build carries the DLL of its own architecture
// (dll/wintun.dll, put there by release.yml) and writes it next to itself
// before the adapter is created.
package wintundll

import (
	"bytes"
	"debug/pe"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"runtime"
)

const fileName = "wintun.dll"

// embedded holds dll/README.md always and dll/wintun.dll in release builds.
//
//go:embed dll
var embedded embed.FS

// machines maps GOARCH to the PE machine of the wintun.dll it can load.
var machines = map[string]uint16{
	"amd64": pe.IMAGE_FILE_MACHINE_AMD64,
	"386":   pe.IMAGE_FILE_MACHINE_I386,
	"arm64": pe.IMAGE_FILE_MACHINE_ARM64,
	"arm":   pe.IMAGE_FILE_MACHINE_ARMNT,
}

// Ensure makes sure a wintun.dll this process can load lies next to the
// running exe: when it is missing, or is not a DLL of this architecture, the
// copy the exe carries is written there. Without such a copy (a build made
// without dll/wintun.dll) it says what the user should do instead.
func Ensure() error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("wintun.dll: не найден путь к wgkeybot.exe: %w", err)
	}
	data, _ := fs.ReadFile(embedded, "dll/"+fileName)
	restored, err := ensureIn(filepath.Dir(exe), data, runtime.GOARCH)
	if restored != "" {
		log.Printf("[wintun] %s next to the exe was %s: wrote the copy the exe carries", fileName, restored)
	}
	return err
}

// ensureIn is Ensure for the folder dir, the carried copy data (nil when the
// build has none) and the architecture goarch. restored says what was wrong
// with the file it replaced ("" when it wrote nothing).
func ensureIn(dir string, data []byte, goarch string) (restored string, err error) {
	want, known := machines[goarch]
	if !known {
		return "", nil // let wintun-go say what it finds
	}
	path := filepath.Join(dir, fileName)

	var problem string
	switch m, err := fileMachine(path); {
	case err == nil && m == want:
		return "", nil
	case err == nil:
		problem = fmt.Sprintf("for another architecture (PE machine %#x)", m)
	case errors.Is(err, fs.ErrNotExist):
		problem = "missing"
	case isPathError(err):
		return "", nil // present but unreadable here: leave it to the loader
	default:
		problem = "not a DLL"
	}

	if m, err := dataMachine(data); err != nil || m != want {
		if problem == "missing" {
			return "", fmt.Errorf("рядом с wgkeybot.exe нет wintun.dll (папка %s). Распакуйте из архива оба файла, "+
				"wgkeybot.exe и wintun.dll, в одну папку и запускайте wgkeybot.exe оттуда, а не прямо из архива", dir)
		}
		return "", fmt.Errorf("wintun.dll рядом с wgkeybot.exe (папка %s) не подходит к этой сборке WgKeyBot. "+
			"Возьмите wintun.dll из того же архива, что и wgkeybot.exe", dir)
	}

	if err := writeAtomic(dir, path, data); err != nil {
		return "", fmt.Errorf("не удалось положить wintun.dll рядом с wgkeybot.exe (папка %s): %w. "+
			"Распакуйте из архива оба файла, wgkeybot.exe и wintun.dll, в одну папку и запускайте wgkeybot.exe оттуда", dir, err)
	}
	return problem, nil
}

// writeAtomic writes data to path through a temporary file in dir, so the
// loader never sees half a DLL.
func writeAtomic(dir, path string, data []byte) error {
	tmp, err := os.CreateTemp(dir, "wintun-*.tmp")
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

// fileMachine is the PE machine of the file at path.
func fileMachine(path string) (uint16, error) {
	f, err := pe.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return f.Machine, nil
}

// dataMachine is the PE machine of the image in data.
func dataMachine(data []byte) (uint16, error) {
	if len(data) == 0 {
		return 0, fs.ErrNotExist
	}
	f, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		return 0, err
	}
	return f.Machine, nil
}

func isPathError(err error) bool {
	var pathErr *fs.PathError
	return errors.As(err, &pathErr)
}
