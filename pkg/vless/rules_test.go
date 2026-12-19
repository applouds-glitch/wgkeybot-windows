package vless

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	primaryURL = "https://panel.example/sub/abc"
	spareAddr  = "https://cdn.example/sub/abc"
)

// Android SubscriptionFallbackTest.

func TestParseFallback(t *testing.T) {
	for _, h := range []string{spareAddr, "  " + spareAddr + "  ", spareAddr + "#eyJmcmFnbWVudCI6MX0"} {
		if got := parseFallback(h, primaryURL); got != spareAddr {
			t.Errorf("%q → %q", h, got)
		}
	}
	for _, h := range []string{"", "   ", "#only-options", "http://spare.example/sub", "spare.example/sub",
		"ftp://spare.example/x", "https://", "https://spare.example/a b", "https://spare.example/\r\nx-evil: 1",
		"https://spare.example/" + strings.Repeat("a", 2100), primaryURL} {
		if got := parseFallback(h, primaryURL); got != "" {
			t.Errorf("%q taken as %q", h, got)
		}
	}
}

func TestFallbackAfterFetch(t *testing.T) {
	check := func(name string, got fallbackAfter, addr string, change fallbackChange) {
		t.Helper()
		if got.address != addr || got.change != change {
			t.Errorf("%s: %+v, want %q %v", name, got, addr, change)
		}
		if strings.Contains(got.describe(), "example") {
			t.Errorf("%s: the log line names the address: %q", name, got.describe())
		}
	}
	check("set", fallbackAfterFetch(spareAddr, "", primaryURL, false), spareAddr, fallbackSet)
	check("same", fallbackAfterFetch(spareAddr, spareAddr, primaryURL, false), spareAddr, fallbackSame)
	other := "https://other.example/sub/1"
	check("other", fallbackAfterFetch(other, spareAddr, primaryURL, false), other, fallbackSet)
	for _, h := range []string{"", " "} {
		check("dropped", fallbackAfterFetch(h, spareAddr, primaryURL, false), "", fallbackDropped)
		check("none", fallbackAfterFetch(h, "", primaryURL, false), "", fallbackNone)
		check("the spare says nothing", fallbackAfterFetch(h, spareAddr, primaryURL, true), spareAddr, fallbackSame)
	}
	check("unreadable keeps", fallbackAfterFetch("http://x.example/", spareAddr, primaryURL, false), spareAddr, fallbackUnreadable)
	check("unreadable, none kept", fallbackAfterFetch("http://x.example/", "", primaryURL, false), "", fallbackUnreadable)
}

func TestFetchWithSpare(t *testing.T) {
	ctx := context.Background()
	ok := func(v string) func() (string, error) { return func() (string, error) { return v, nil } }
	failing := func(k Kind) func() (string, error) {
		return func() (string, error) { return "", &FetchError{Kind: k, Detail: k.String()} }
	}
	noSpare := func() (string, error) { t.Fatal("the spare was asked"); return "", nil }

	if v, from, err := fetchWithSpare(ctx, ok("p"), noSpare, nil); v != "p" || from || err != nil {
		t.Errorf("panel answered: %q %v %v", v, from, err)
	}
	for _, k := range []Kind{Unreachable, Unusable} {
		if v, from, err := fetchWithSpare(ctx, failing(k), ok("s"), nil); v != "s" || !from || err != nil {
			t.Errorf("%v: %q %v %v", k, v, from, err)
		}
	}
	for _, k := range []Kind{Refused, DeviceLimit} {
		if _, _, err := fetchWithSpare(ctx, failing(k), noSpare, nil); KindOf(err) != k {
			t.Errorf("%v: err = %v", k, err)
		}
	}
	if _, _, err := fetchWithSpare[string](ctx, failing(Unreachable), nil, nil); KindOf(err) != Unreachable {
		t.Errorf("no spare: %v", err)
	}
	// Both failing: the panel's failure, unless the spare refused the device.
	if _, _, err := fetchWithSpare(ctx, failing(Unusable), failing(Unreachable), nil); KindOf(err) != Unusable {
		t.Errorf("both: %v", err)
	}
	if _, _, err := fetchWithSpare(ctx, failing(Unreachable), failing(DeviceLimit), nil); KindOf(err) != DeviceLimit {
		t.Errorf("spare refused: %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := fetchWithSpare(cancelled, failing(Unreachable), noSpare, nil); err == nil {
		t.Error("a cancelled fetch asked the spare")
	}
}

func TestWithRetries(t *testing.T) {
	ctx := context.Background()
	calls := 0
	_, err := withRetries(ctx, 3, nil, func(int) (int, error) {
		calls++
		return 0, &FetchError{Kind: Unreachable, Retryable: true}
	})
	if err == nil || calls != 3 {
		t.Errorf("retryable: %d calls, err %v", calls, err)
	}
	calls = 0
	_, _ = withRetries(ctx, 3, nil, func(int) (int, error) {
		calls++
		return 0, &FetchError{Kind: Unreachable}
	})
	if calls != 1 {
		t.Errorf("final: %d calls", calls)
	}
	calls = 0
	_, _ = withRetries(ctx, 3, nil, func(int) (int, error) { calls++; return 0, errors.New("other") })
	if calls != 1 {
		t.Errorf("not a FetchError: %d calls", calls)
	}
}

// Android ConnectSourceTest.

func TestDecide(t *testing.T) {
	// Android 4f746b62: the panel first only without a copy.
	if Decide(false) != FetchFirst || Decide(true) != SavedNow {
		t.Error("Decide")
	}
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		age  time.Duration
		want bool
	}{
		{-time.Minute, true}, {0, false}, {23 * time.Hour, false}, {RefreshMinAge, true}, {72 * time.Hour, true},
	} {
		if got := RefreshAfterConnect(now.Add(-c.age), now); got != c.want {
			t.Errorf("age %v: refresh %v, want %v", c.age, got, c.want)
		}
	}
}

func TestProofAndCopyID(t *testing.T) {
	at := time.UnixMilli(1765630000000)
	id := CopyID(primaryURL, at)
	if len(id) != 64 || strings.Contains(id, "panel") {
		t.Errorf("copy id %q", id)
	}
	if CopyID(primaryURL, at.Add(time.Millisecond)) == id || CopyID(spareAddr, at) == id {
		t.Error("the id does not change with the copy")
	}
	for _, c := range []struct {
		p    Proof
		want string
	}{
		{Proof{}, "none yet"}, {Proof{Copy: "other", Proven: true}, "none yet"},
		{Proof{Copy: id}, "did not get through"}, {Proof{Copy: id, Proven: true}, "got through"},
	} {
		if got := c.p.LastConnect(id); got != c.want {
			t.Errorf("%+v: %q, want %q", c.p, got, c.want)
		}
	}
}

// Android XrayDeviceIdTest.

func TestDeviceID(t *testing.T) {
	// The same derivation as Android's: pinned to its test's value.
	if got := DeriveDeviceID("a1b2c3d4e5f60718"); got != "be8b1722dacaa519" {
		t.Errorf("derived %q, want Android's be8b1722dacaa519", got)
	}
	guid := "4f3b2a10-9c8d-4e7f-a6b5-c4d3e2f10a9b"
	id := DeriveDeviceID(guid)
	if len(id) != 16 || strings.Trim(id, "0123456789abcdef") != "" || strings.Contains(guid, id) {
		t.Errorf("id %q", id)
	}
	for _, same := range []string{" {4F3B2A10-9C8D-4E7F-A6B5-C4D3E2F10A9B}\n", strings.ToUpper(guid)} {
		if DeriveDeviceID(same) != id {
			t.Errorf("%q gives another id", same)
		}
	}
	for _, bad := range []string{"", " ", "1234567", "00000000-0000-0000-0000-000000000000", "{ffffffff-ffff-ffff-ffff-ffffffffffff}", "not-a-guid-at-all"} {
		if got := DeriveDeviceID(bad); got != "" {
			t.Errorf("%q gives %q", bad, got)
		}
	}

	never := func() string { t.Fatal("asked"); return "" }
	if c := ChooseDeviceID("bench", guid, never, never); c != (DeviceIDChoice{ID: "bench"}) {
		t.Errorf("override: %+v", c)
	}
	if c := ChooseDeviceID("", guid, never, never); c != (DeviceIDChoice{ID: id}) {
		t.Errorf("derived: %+v", c)
	}
	if c := ChooseDeviceID("", "", func() string { return "kept" }, never); c != (DeviceIDChoice{ID: "kept"}) {
		t.Errorf("stored: %+v", c)
	}
	if c := ChooseDeviceID("", "", func() string { return "" }, func() string { return "new" }); c != (DeviceIDChoice{ID: "new", StoreRandom: true}) {
		t.Errorf("generated: %+v", c)
	}
	shown := fmt.Sprint(ChooseDeviceID("", guid, never, never), fmt.Sprintf("%v %+v", testDevice, testDevice))
	if strings.Contains(shown, id) || strings.Contains(shown, testDevice.ID) {
		t.Errorf("printed with the id: %s", shown)
	}
	if r := NewRandomDeviceID(); len(r) != 16 || r == NewRandomDeviceID() {
		t.Errorf("random id %q", r)
	}
}
