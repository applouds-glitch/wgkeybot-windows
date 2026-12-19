// wgkeybot (not upstream).

package happrouting

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"
)

// Ported from ui/src/test/java/com/wireguard/android/xray/XrayRoutingTest.kt
// (the header, the log line and the codes; the refusal key is in
// profile_test.go). Not ported: the screen's status and the bounded wait,
// which are Swift's.

func routingProfileJSON() *jo {
	return obj(
		"Name", "Bypass RU",
		"Geoipurl", "https://cdn.panel.example/geoip.dat",
		"Geositeurl", "https://cdn.panel.example/geosite.dat",
		"LastUpdated", 1765400000,
		"DirectSites", strs("geosite:category-ru"),
		"DirectIp", strs("geoip:private"),
	)
}

func routingHeader(js string) string {
	return "happ://routing/add/" + base64.StdEncoding.EncodeToString([]byte(js))
}

// "a profile in the header is kept, in canonical form"
func TestHeaderProfileKeptCanonical(t *testing.T) {
	pj := routingProfileJSON().String()
	profile := mustProfile(t, pj)
	a := AfterFetch(routingHeader(pj), "", false)
	if a.Change != ChangeSet || a.ProfileJSON != profile.JSON() {
		t.Fatalf("a = %+v", a)
	}
	// The same again.
	if c := AfterFetch(routingHeader(pj), a.ProfileJSON, false).Change; c != ChangeSame {
		t.Fatalf("same = %s", c)
	}
	// A changed one replaces it.
	newer := routingProfileJSON().put("LastUpdated", 1765500000).String()
	b := AfterFetch(routingHeader(newer), a.ProfileJSON, false)
	if b.Change != ChangeSet || *mustProfile(t, b.ProfileJSON).LastUpdated != 1765500000 {
		t.Fatalf("b = %+v", b)
	}
}

// "no header drops the saved profile"
func TestNoHeaderDropsTheSavedProfile(t *testing.T) {
	saved := mustProfile(t, routingProfileJSON().String()).JSON()
	for _, h := range []string{"", "  "} {
		if a := AfterFetch(h, saved, false); a.Change != ChangeDropped || a.ProfileJSON != "" {
			t.Errorf("%q: %+v", h, a)
		}
		if c := AfterFetch(h, "", false).Change; c != ChangeNone {
			t.Errorf("%q, none saved: %s", h, c)
		}
	}
}

// "the spare address saying nothing keeps the saved profile"
func TestSpareSayingNothingKeepsTheProfile(t *testing.T) {
	saved := mustProfile(t, routingProfileJSON().String()).JSON()
	for _, h := range []string{"", "  "} {
		if a := AfterFetch(h, saved, true); a.Change != ChangeSame || a.ProfileJSON != saved {
			t.Errorf("%q: %+v", h, a)
		}
		if c := AfterFetch(h, "", true).Change; c != ChangeNone {
			t.Errorf("%q, none saved: %s", h, c)
		}
	}
	// What the spare does say counts as the panel's word.
	if c := AfterFetch("happ://routing/off", saved, true).Change; c != ChangeOff {
		t.Errorf("off from the spare: %s", c)
	}
	newer := routingProfileJSON().put("LastUpdated", 1765500000).String()
	if c := AfterFetch(routingHeader(newer), saved, true).Change; c != ChangeSet {
		t.Errorf("a new one from the spare: %s", c)
	}
}

// "routing off drops it"
func TestRoutingOffDropsIt(t *testing.T) {
	saved := mustProfile(t, routingProfileJSON().String()).JSON()
	if a := AfterFetch("happ://routing/off", saved, false); a.Change != ChangeOff || a.ProfileJSON != "" {
		t.Fatalf("a = %+v", a)
	}
}

// "an unreadable header keeps what was saved"
func TestUnreadableHeaderKeepsWhatWasSaved(t *testing.T) {
	saved := mustProfile(t, routingProfileJSON().String()).JSON()
	for _, h := range []string{"happ://routing/add/!!!", "vless://abc", routingHeader("[1]")} {
		if a := AfterFetch(h, saved, false); a.Change != ChangeUnreadable || a.ProfileJSON != saved {
			t.Errorf("%q: %+v", h, a)
		}
		if a := AfterFetch(h, "", false); a.Change != ChangeUnreadable || a.ProfileJSON != "" {
			t.Errorf("%q, none saved: %+v", h, a)
		}
	}
	// A saved value that is no profile any more counts as none.
	if a := AfterFetch("happ://routing/add/!!!", "{", false); a.ProfileJSON != "" {
		t.Fatalf("a = %+v", a)
	}
}

// "the log line carries the summary, never an entry or a URL"
func TestLogLineCarriesTheSummaryOnly(t *testing.T) {
	pj := routingProfileJSON().String()
	saved := mustProfile(t, pj).JSON()
	for _, a := range []AfterFetchResult{
		AfterFetch(routingHeader(pj), "", false),
		AfterFetch(routingHeader(pj), saved, false),
		AfterFetch("happ://routing/add/!!!", saved, false),
		AfterFetch("", saved, false),
	} {
		line := Describe(a)
		for _, secret := range []string{"category-ru", "panel.example", "https"} {
			if strings.Contains(line, secret) {
				t.Errorf("%q holds %q", line, secret)
			}
		}
	}
	if line := Describe(AfterFetch(routingHeader(pj), "", false)); !strings.Contains(line, "Bypass RU") {
		t.Errorf("%q lacks the name", line)
	}
}

// "the codes a cut holds - the profile's and the subscription's own"
func TestWantedCodesProfileAndSubscription(t *testing.T) {
	p := mustProfile(t, routingProfileJSON().String())
	body := `[{"routing": {"rules": [{"ip": ["geoip:ru"], "outboundTag": "direct"}]}}]`
	wanted := WantedCodes(p, body)
	for file, codes := range p.GeoCodes() {
		if !containsAll(wanted[file], codes) {
			t.Errorf("%s: %v lacks %v", file, wanted[file], codes)
		}
	}
	if !slices.Contains(wanted["geoip.dat"], "RU") {
		t.Errorf("geoip.dat = %v", wanted["geoip.dat"])
	}
	if !sameCodes(WantedCodes(p), p.GeoCodes()) {
		t.Error("no body: not the profile's codes")
	}
}
