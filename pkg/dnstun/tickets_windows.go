//go:build windows

package dnstun

import (
	"errors"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

func sealTicketFile(data []byte) ([]byte, error) {
	in := windows.DataBlob{Size: uint32(len(data)), Data: unsafe.SliceData(data)}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	return copyTicketBlob(out), nil
}

func openTicketFile(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("dnstun: empty ticket file")
	}
	in := windows.DataBlob{Size: uint32(len(data)), Data: unsafe.SliceData(data)}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	return copyTicketBlob(out), nil
}

func copyTicketBlob(blob windows.DataBlob) []byte {
	defer windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(blob.Data))))
	return slices.Clone(unsafe.Slice(blob.Data, blob.Size))
}
