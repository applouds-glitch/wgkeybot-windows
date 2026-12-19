// wgkeybot (not upstream).

package happrouting

import (
	"encoding/json"
	"strings"
	"testing"
)

// The JSON entry points' own cases (the full path is in xray_test.go).

func profileCall(t *testing.T, in ProfileInput) ProfileOutput {
	t.Helper()
	var out ProfileOutput
	if err := json.Unmarshal([]byte(ProfileJSON(mustJSON(t, in))), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestProfileJSONCases(t *testing.T) {
	pj := mustProfile(t, bypassJSON().String()).JSON()

	// The stored profile, no fetch.
	s := profileCall(t, ProfileInput{Previous: pj, NowMs: nowMs})
	if s.Change != ChangeStored || s.Profile != pj || s.Name != "Bypass RU" || len(s.Files) != 2 {
		t.Fatalf("stored = %+v", s)
	}
	for _, f := range s.Files {
		if f.Plan != PlanDownload || f.Reason != ReasonMissing {
			t.Errorf("no dir: %+v", f)
		}
	}
	// Nothing stored, no fetch.
	if n := profileCall(t, ProfileInput{}); n.Change != ChangeNone || n.Profile != "" || n.Files == nil {
		t.Fatalf("none = %+v", n)
	}
	// A fetch that turned routing off.
	if o := profileCall(t, ProfileInput{Fetched: true, Header: "happ://routing/off", Previous: pj}); o.Change != ChangeOff || o.Profile != "" {
		t.Fatalf("off = %+v", o)
	}
	// An unreadable header keeps the stored one, and plans for it.
	u := profileCall(t, ProfileInput{Fetched: true, Header: "happ://routing/add/!!!", Previous: pj})
	if u.Change != ChangeUnreadable || u.Profile != pj || len(u.Files) != 2 {
		t.Fatalf("unreadable = %+v", u)
	}
	// The log and the summary are safe; the URLs are only where Swift needs them.
	for _, line := range []string{s.Log, s.Summary, u.Log} {
		for _, secret := range []string{"panel.example", "category-ru", "https"} {
			if strings.Contains(line, secret) {
				t.Errorf("%q holds %q", line, secret)
			}
		}
	}
	// Garbage input: an error field, valid JSON.
	var g ProfileOutput
	if err := json.Unmarshal([]byte(ProfileJSON("not json")), &g); err != nil || g.Error == "" {
		t.Fatalf("garbage = %+v, %v", g, err)
	}
	var sg SyncOutput
	if err := json.Unmarshal([]byte(SyncGeoJSON("{}")), &sg); err != nil || sg.Error == "" {
		t.Fatalf("sync without a profile = %+v, %v", sg, err)
	}
}
