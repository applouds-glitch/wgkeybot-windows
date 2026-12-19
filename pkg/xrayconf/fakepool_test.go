// wgkeybot (not upstream).

package xrayconf

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/dns/fakedns"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
)

// The fakedns pool cap (capFakePools, iOS, 2026-12-13): each case is
// prepared, its fakedns section and report checked, and the result loaded
// by Xray's own loader and core.New.

// fakeServer is a server with FakeDNS of its own; extra is spliced into the
// config object (a fakedns section, a dns queryStrategy, …).
func fakeServer(servers, extra string) string {
	return `[{"remarks": "F",
  "inbounds": [{"tag": "socks", "port": 10808, "protocol": "socks", "sniffing": {"enabled": true, "destOverride": ["fakedns", "http", "tls"]}}],
  "outbounds": [{"tag": "direct", "protocol": "freedom"}],
  "dns": {"servers": ` + servers + `}` + extra + `}]`
}

func prepareFake(t *testing.T, body, optionsJSON string) (map[string]any, *FakePoolCap) {
	t.Helper()
	var res Result
	if err := json.Unmarshal([]byte(PrepareJSON(body, 0, optionsJSON)), &res); err != nil {
		t.Fatal(err)
	}
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	pb, err := serial.LoadJSONConfig(strings.NewReader(res.Config))
	if err != nil {
		t.Fatalf("Xray refuses the config: %v", err)
	}
	inst, err := core.New(pb)
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	inst.Close()
	var cfg map[string]any
	if err := json.Unmarshal([]byte(res.Config), &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg, res.FakePool
}

func sameJSON(t *testing.T, want string, got any) {
	t.Helper()
	var w any
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(w)
	b, _ := json.Marshal(got)
	if string(a) != string(b) {
		t.Errorf("got %s, want %s", b, a)
	}
}

func TestFakePoolCap(t *testing.T) {
	for _, c := range []struct {
		name, servers, extra, options string
		pool                          string
		report                        *FakePoolCap
		body                          string
	}{
		{"65535 → 10000", `["fakedns", "1.1.1.1"]`, `, "fakedns": {"ipPool": "198.18.0.0/15", "poolSize": 65535}`, `{"mtu": 1500}`,
			`{"ipPool": "198.18.0.0/15", "poolSize": 10000}`, &FakePoolCap{Was: 65535, Now: 10000}, ""},
		{"two pools, half each", `["fakedns", "1.1.1.1"]`,
			`, "fakedns": [{"ipPool": "198.18.0.0/15", "poolSize": 32768}, {"ipPool": "fc00::/18", "poolSize": 32768}]`, `{"mtu": 1500}`,
			`[{"ipPool": "198.18.0.0/15", "poolSize": 5000}, {"ipPool": "fc00::/18", "poolSize": 5000}]`, &FakePoolCap{Was: 65536, Now: 10000}, ""},
		{"two pools, no IPv6 on the TUN", `["fakedns", "1.1.1.1"]`,
			`, "fakedns": [{"ipPool": "198.18.0.0/15", "poolSize": 32768}, {"ipPool": "fc00::/18", "poolSize": 32768}]`, `{"mtu": 1200}`,
			`[{"ipPool": "198.18.0.0/15", "poolSize": 10000}]`, &FakePoolCap{Was: 65536, Now: 10000, IPv6Dropped: true}, ""},
		{"no section, the server present: Xray's defaults, capped", `[{"address": " FakeDNS "}, "1.1.1.1"]`, ``, `{"mtu": 1500}`,
			`[{"ipPool": "198.18.0.0/15", "poolSize": 5000}, {"ipPool": "2001:2::/48", "poolSize": 5000}]`, &FakePoolCap{Was: 65536, Now: 10000, Written: true}, ""},
		{"no section, UseIPv4", ``, ``, `{}`, `{"ipPool": "198.18.0.0/15", "poolSize": 10000}`,
			&FakePoolCap{Was: 65535, Now: 10000, Written: true},
			strings.Replace(fakeServer(`["fakedns", "1.1.1.1"]`, ""), `"servers": ["fakedns", "1.1.1.1"]`, `"servers": ["fakedns", "1.1.1.1"], "queryStrategy": "UseIPv4"`, 1)},
		{"null section, the server present, no IPv6", `["fakedns", "1.1.1.1"]`, `, "fakedns": null`, `{"mtu": 1200}`,
			`{"ipPool": "198.18.0.0/15", "poolSize": 10000}`, &FakePoolCap{Was: 65536, Now: 10000, Written: true, IPv6Dropped: true}, ""},
		{"a small pool left alone", `["fakedns", "1.1.1.1"]`, `, "fakedns": {"ipPool": "198.18.0.0/15", "poolSize": 100}`, `{}`,
			`{"ipPool": "198.18.0.0/15", "poolSize": 100}`, nil, ""},
		{"the option", `["fakedns", "1.1.1.1"]`, `, "fakedns": {"ipPool": "198.18.0.0/15", "poolSize": 65535}`, `{"max_fake_pool": 2000}`,
			`{"ipPool": "198.18.0.0/15", "poolSize": 2000}`, &FakePoolCap{Was: 65535, Now: 2000}, ""},
		{"a pool without the server is capped too", `["1.1.1.1"]`, `, "fakedns": {"ipPool": "198.18.0.0/15", "poolSize": 65535}`, `{}`,
			`{"ipPool": "198.18.0.0/15", "poolSize": 10000}`, &FakePoolCap{Was: 65535, Now: 10000}, ""},
		{"no FakeDNS at all", `["1.1.1.1"]`, ``, `{}`, ``, nil, ""},
		// Windows-side: keep_fake_pools leaves the provider's pools, and
		// Xray's own defaults, as they are.
		{"kept: 65535 stays", `["fakedns", "1.1.1.1"]`, `, "fakedns": {"ipPool": "198.18.0.0/15", "poolSize": 65535}`,
			`{"mtu": 1500, "keep_fake_pools": true}`, `{"ipPool": "198.18.0.0/15", "poolSize": 65535}`, nil, ""},
		{"kept: no section written", `["fakedns", "1.1.1.1"]`, ``, `{"keep_fake_pools": true, "max_fake_pool": 2000}`, ``, nil, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			body := c.body
			if body == "" {
				body = fakeServer(c.servers, c.extra)
			}
			cfg, report := prepareFake(t, body, c.options)
			v, has := cfg["fakedns"]
			if c.pool == "" {
				if has {
					t.Errorf("a fakedns section: %v", v)
				}
			} else {
				sameJSON(t, c.pool, v)
			}
			switch {
			case c.report == nil && report != nil:
				t.Errorf("report %+v, want none", *report)
			case c.report != nil && (report == nil || *report != *c.report):
				t.Errorf("report %+v, want %+v", report, *c.report)
			}
		})
	}
	// The report is in the answer only when something changed.
	if s := PrepareJSON(fakeServer(`["1.1.1.1"]`, ""), 0, ""); strings.Contains(s, "fake_pool") {
		t.Errorf("fake_pool without a change: %s", s)
	}
	if s := PrepareJSON(fakeServer(`["fakedns"]`, ""), 0, ""); !strings.Contains(s, `"fake_pool":{"was":65536,"now":10000,"written":true}`) {
		t.Errorf("no fake_pool report: %s", s)
	}
}

// The default never applies: the pool Xray builds is the capped one.
func TestFakePoolCapReachesXray(t *testing.T) {
	for body, want := range map[string]int64{
		fakeServer(`["fakedns"]`, `, "fakedns": {"ipPool": "198.18.0.0/15", "poolSize": 65535}`): 10000,
		fakeServer(`["fakedns"]`, ``): 5000,
	} {
		var res Result
		_ = json.Unmarshal([]byte(PrepareJSON(body, 0, "")), &res)
		pb, err := serial.LoadJSONConfig(strings.NewReader(res.Config))
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, app := range pb.App {
			m, err := app.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			if multi, ok := m.(*fakedns.FakeDnsPoolMulti); ok {
				found = true
				for _, p := range multi.Pools {
					if p.LruSize != want {
						t.Errorf("pool %s of %d names, want %d", p.IpPool, p.LruSize, want)
					}
				}
			}
		}
		if !found {
			t.Fatal("no fakedns app")
		}
	}
}
