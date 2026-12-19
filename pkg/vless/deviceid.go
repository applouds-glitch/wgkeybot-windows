package vless

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// Which device id the subscription request sends as x-hwid (Android
// XrayDeviceId.kt, 77b3aaf9).
//
// WHY not a random id per install (Android, 2026-12-11, the user: "сделай
// hwid устойчивым к переустановке"): the Remnawave panel counts every
// distinct x-hwid as one of the user's device slots (its HWID limit). An id
// generated per install comes out new after a reinstall, takes another slot,
// and the old one stays taken until someone removes it in the panel.
//
// So on Windows the id comes from the machine's MachineGuid
// (HKLM\SOFTWARE\Microsoft\Cryptography, read by winbridge), Windows' own id
// of this installation of Windows: it stays across a reinstall of the app,
// even a removal of its folder, and changes when Windows is installed anew.
// Two computers cloned from one image without sysprep share it, and with it
// one slot: the same as one computer to the panel.
//
// The raw MachineGuid is never sent: the id is the first 16 lowercase hex
// characters of SHA-256 over DerivationPrefix + the GUID — Android's prefix,
// so the derivation is the same on every platform of ours, and the format the
// panel already accepted live (16 hex). When the GUID is of no use, the id is
// a random one, generated once and kept (under DPAPI) by the caller.

// DerivationPrefix is mixed into the hash so that the id is ours alone. Not a
// secret, but never to be changed: a new prefix is a new id on every device,
// and a new slot for each.
const DerivationPrefix = "wgkeybot/xray/x-hwid/v1:"

// idHexChars is the id's length in hex characters.
const idHexChars = 16

// minMachineIDChars: shorter than this (dashes and braces aside) is no
// MachineGuid (it is 32 hex digits).
const minMachineIDChars = 8

// DeviceIDChoice is what to send, and whether ID is a newly generated random
// one the caller must store before sending it.
type DeviceIDChoice struct {
	ID          string
	StoreRandom bool
}

// String keeps the id out of a log line that prints the choice.
func (c DeviceIDChoice) String() string {
	return fmt.Sprintf("DeviceIDChoice{ID:<hidden>, StoreRandom:%v}", c.StoreRandom)
}

// ChooseDeviceID is the id, in this order: override (a bench) when given; the
// one derived from machineID when it is usable; the random id kept from
// before (stored); a new one from generate, which the caller stores
// (StoreRandom) before the first request carries it — a second id after a
// crash in between would take a second slot. stored and generate are asked
// only when reached.
func ChooseDeviceID(override, machineID string, stored func() string, generate func() string) DeviceIDChoice {
	if override != "" {
		return DeviceIDChoice{ID: override}
	}
	if id := DeriveDeviceID(machineID); id != "" {
		return DeviceIDChoice{ID: id}
	}
	if stored != nil {
		if id := stored(); id != "" {
			return DeviceIDChoice{ID: id}
		}
	}
	return DeviceIDChoice{ID: generate(), StoreRandom: true}
}

// DeriveDeviceID is the id derived from machineID, "" when it is not usable.
func DeriveDeviceID(machineID string) string {
	usable := usableMachineID(machineID)
	if usable == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(DerivationPrefix + usable))
	return hex.EncodeToString(sum[:])[:idHexChars]
}

// usableMachineID is machineID trimmed, without braces and lowercased, if it
// can tell this computer from others: at least minMachineIDChars hex digits
// and not one digit repeated (the all-zero GUID of a broken or scrubbed
// image: every such computer would share one id). "" otherwise.
func usableMachineID(machineID string) string {
	v := strings.ToLower(strings.Trim(strings.TrimSpace(machineID), "{}"))
	digits := strings.ReplaceAll(v, "-", "")
	if len(digits) < minMachineIDChars {
		return ""
	}
	for _, r := range digits {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return ""
		}
	}
	if strings.Count(digits, digits[:1]) == len(digits) {
		return ""
	}
	return v
}

// NewRandomDeviceID is a random id of the same format: 8 random bytes in hex.
func NewRandomDeviceID() string {
	b := make([]byte, idHexChars/2)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
