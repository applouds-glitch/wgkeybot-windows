//go:build windows

package winbridge

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"
)

// The subscription address is read from either field, subscription_url
// first, and only when it is an https address; a field of another type
// does not fail the answer it came with.
func TestSubscriptionURLOf(t *testing.T) {
	for _, c := range []struct{ body, want string }{
		{`{"config":"x","subscription_url":"https://a.example/s/1","subscription_page":"https://b.example/s/2"}`, "https://a.example/s/1"},
		{`{"config":"x","subscription_url":null,"subscription_page":" https://b.example/s/2 "}`, "https://b.example/s/2"},
		{`{"config":"x","subscription_url":"http://a.example/s","subscription_page":{"x":1}}`, ""},
		{`{"config":"x","subscription_page":42}`, ""},
		{`{"config":"x","subscription_page":"null"}`, ""},
		{`{"config":"x"}`, ""},
	} {
		var result struct {
			Config  string      `json:"config"`
			SubURL  looseString `json:"subscription_url"`
			SubPage looseString `json:"subscription_page"`
		}
		if err := json.Unmarshal([]byte(c.body), &result); err != nil {
			t.Fatalf("%s: %v", c.body, err)
		}
		if result.Config != "x" {
			t.Errorf("%s: config lost", c.body)
		}
		if got := subscriptionURLOf(result.SubURL, result.SubPage); got != c.want {
			t.Errorf("%s → %q, want %q", c.body, got, c.want)
		}
	}
}

// The VPN mode keeps IPv6, which has no route into the adapter, from
// leaving around it (as Android's IPv4-only TUN does), and DNS inside; the
// SOCKS mode has no adapter and no filters.
func TestVLESSOptionsBlockLeaks(t *testing.T) {
	vpn := vlessOptions(true, 1080)
	if !slices.Equal(vpn.TunBlockLeak, []string{"misconfigtun", "dns"}) {
		t.Errorf("VPN filters = %v, want misconfigtun and dns", vpn.TunBlockLeak)
	}
	if len(vpn.TunRoutes) != 1 || vpn.TunRoutes[0] != "0.0.0.0/0" {
		t.Errorf("VPN routes = %v: with an IPv6 one misconfigtun would block nothing", vpn.TunRoutes)
	}
	if len(vpn.TunDNS) == 0 {
		t.Error("no DNS on the adapter: Xray refuses to keep DNS inside without it")
	}
	if socks := vlessOptions(false, 1080); len(socks.TunBlockLeak) != 0 {
		t.Errorf("SOCKS filters = %v", socks.TunBlockLeak)
	}
}

// Xray's refusal to start without its WFP filters (proxy/tun/tun_windows.go)
// is told apart from other start failures, and named to the user.
func TestLeakFiltersRefused(t *testing.T) {
	refused := "failed to start inbound > unable to block [::/0]:misconfigtun outside the TUN " +
		"(remove autoSystemWfpBlockLeak to run without) > FwpmEngineOpen0 failed"
	if !leakFiltersRefused(refused) {
		t.Error("the WFP refusal not recognized")
	}
	if leakFiltersRefused("bind: Only one usage of each socket address") {
		t.Error("a busy port taken for the WFP refusal")
	}
	if got := vlessStartReason(-3, refused); got != "Windows не дала поставить фильтры, которые не пускают IPv6 и DNS мимо туннеля" {
		t.Errorf("reason = %q", got)
	}
}

// The probe of the VPN mode dials IPv4 only: IPv6 has no route into the
// adapter, and through the physical network it would prove nothing.
func TestIPv4Only(t *testing.T) {
	for network, want := range map[string]string{"tcp": "tcp4", "udp": "udp4", "tcp4": "tcp4", "tcp6": "tcp6", "unix": "unix"} {
		if got := ipv4Only(network); got != want {
			t.Errorf("%s → %s, want %s", network, got, want)
		}
	}
	if vlessProbeClient("").Transport.(*http.Transport).DialContext == nil {
		t.Error("the VPN probe dials as the system would, IPv6 first")
	}
	if tr := vlessProbeClient("127.0.0.1:1080").Transport.(*http.Transport); tr.Proxy == nil {
		t.Error("the SOCKS probe goes around Xray's SOCKS inbound")
	}
}

// A switch that did not hold puts the previous server back as the choice,
// also when neither runs; a disconnect during it leaves the new one (Android
// 903c7d64).
func TestSwitchKeepsChoice(t *testing.T) {
	for outcome, want := range map[VLESSSwitchOutcome]bool{
		VLESSSwitched:      true,
		VLESSSwitchAborted: true,
		VLESSKeptPrevious:  false,
		VLESSSwitchDown:    false,
		VLESSSwitchNotNow:  false,
	} {
		if got := outcome.KeepsChoice(); got != want {
			t.Errorf("outcome %d keeps the new choice: %v, want %v", outcome, got, want)
		}
	}
}
