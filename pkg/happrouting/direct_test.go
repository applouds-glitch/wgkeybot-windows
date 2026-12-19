// wgkeybot (not upstream).

package happrouting

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// DirectCIDRs: Happ's DirectIp exclusion (HappVpnService.java 598-614:
// single addresses only), IPv4 only, the TUN's network and 0.0.0.0 left in.
func TestDirectCIDRs(t *testing.T) {
	p := &Profile{DirectIP: []string{
		"192.0.2.10",       // kept, /32
		" 192.0.2.11 ",     // trimmed, kept
		"192.0.2.10",       // duplicate
		"198.51.100.0/24",  // a CIDR: Happ leaves it in the tunnel
		"geoip:ru",         // a code
		"ext:my.dat:ru",    // a code
		"2001:db8::1",      // IPv6: no IPv6 on the TUN
		"::ffff:192.0.2.9", // IPv4 in IPv6 notation
		"0.0.0.0",          // no host
		"172.19.0.1",       // the TUN's own address
		"010.0.0.1",        // leading zeros
		"300.1.1.1",        // not an address
	}}
	got, skipped := DirectCIDRs(p, "", false)
	if !slices.Equal(got, []string{"192.0.2.10/32", "192.0.2.11/32"}) || skipped != 10 {
		t.Fatalf("got %v, skipped %d", got, skipped)
	}

	// With CIDRs: masked, /8 or longer, never the TUN's network.
	q := &Profile{DirectIP: []string{"10.1.2.3/8", "10.0.0.0/8", "198.51.100.7/24", "1.0.0.0/7", "0.0.0.0/0",
		"172.16.0.0/12", "192.0.2.10", "2001:db8::/32", "203.0.113.0/33"}}
	got, skipped = DirectCIDRs(q, "", true)
	if !slices.Equal(got, []string{"10.0.0.0/8", "198.51.100.0/24", "192.0.2.10/32"}) || skipped != 6 {
		t.Fatalf("with CIDRs: got %v, skipped %d", got, skipped)
	}

	// Another TUN network; a broken one falls back to the default.
	if got, _ := DirectCIDRs(&Profile{DirectIP: []string{"172.19.0.1", "10.7.0.1"}}, "10.7.0.0/24", false); !slices.Equal(got, []string{"172.19.0.1/32"}) {
		t.Fatalf("tun 10.7.0.0/24: %v", got)
	}
	if got, _ := DirectCIDRs(&Profile{DirectIP: []string{"172.19.0.2"}}, "fd00::/64", false); len(got) != 0 {
		t.Fatalf("an IPv6 tun_cidr is not the default: %v", got)
	}

	// The cap.
	var many []string
	for i := 0; i < MaxDirectCIDRs+10; i++ {
		many = append(many, "10.0."+itoa(i/250)+"."+itoa(i%250+1))
	}
	got, skipped = DirectCIDRs(&Profile{DirectIP: many}, "", false)
	if len(got) != MaxDirectCIDRs || skipped != 10 || got[0] != "10.0.0.1/32" {
		t.Fatalf("cap: %d kept, %d skipped", len(got), skipped)
	}
	if got, skipped := DirectCIDRs(nil, "", false); got == nil || len(got) != 0 || skipped != 0 {
		t.Fatal("nil profile")
	}
}

// tnlHappRoutingProfile's direct_cidrs and direct_cidrs_skipped, after a
// fetch and from the stored profile; the log has counts, no address.
func TestProfileJSONDirectCIDRs(t *testing.T) {
	js := obj("Name", "D", "GlobalProxy", true, "DirectIp", strs("192.0.2.10", "198.51.100.0/24", "geoip:ru", "172.19.0.2")).String()
	head := "happ://routing/add/" + base64.StdEncoding.EncodeToString([]byte(js))
	run := func(in ProfileInput) ProfileOutput {
		var out ProfileOutput
		if err := json.Unmarshal([]byte(ProfileJSON(mustJSON(t, in))), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	fetched := run(ProfileInput{Fetched: true, Header: head})
	if !slices.Equal(fetched.DirectCIDRs, []string{"192.0.2.10/32"}) || fetched.DirectCIDRsSkipped != 3 {
		t.Fatalf("fetched: %v, %d", fetched.DirectCIDRs, fetched.DirectCIDRsSkipped)
	}
	stored := run(ProfileInput{Previous: fetched.Profile})
	if !slices.Equal(stored.DirectCIDRs, fetched.DirectCIDRs) || stored.DirectCIDRsSkipped != 3 {
		t.Fatalf("stored: %v, %d", stored.DirectCIDRs, stored.DirectCIDRsSkipped)
	}
	cidrs := run(ProfileInput{Previous: fetched.Profile, DirectIncludeCIDRs: true, TunCIDR: "10.9.0.0/30"})
	if !slices.Equal(cidrs.DirectCIDRs, []string{"192.0.2.10/32", "198.51.100.0/24", "172.19.0.2/32"}) || cidrs.DirectCIDRsSkipped != 1 {
		t.Fatalf("with CIDRs: %v, %d", cidrs.DirectCIDRs, cidrs.DirectCIDRsSkipped)
	}
	for _, o := range []ProfileOutput{fetched, stored, cidrs} {
		if strings.Contains(o.Log, "192.0.2") || strings.Contains(o.Summary, "192.0.2") || strings.Contains(o.Log, "198.51") {
			t.Fatalf("an address in the log: %q / %q", o.Log, o.Summary)
		}
		if !strings.Contains(o.Log, "left out of the tunnel") {
			t.Fatalf("no count in the log: %q", o.Log)
		}
	}
	// No profile: an empty list, not null.
	raw := ProfileJSON(`{"fetched": false}`)
	if !strings.Contains(raw, `"direct_cidrs":[]`) || !strings.Contains(raw, `"direct_cidrs_skipped":0`) {
		t.Fatalf("no profile: %s", raw)
	}
}
