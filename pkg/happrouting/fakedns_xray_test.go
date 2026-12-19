// wgkeybot (not upstream).

package happrouting

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	gonet "net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/infra/conf/serial"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/wgkeybot/windows/pkg/xrayconf"
)

// FakeDNS as Happ writes it (fakedns.go), against real Xray, on the host and
// without the network: a profile with FakeDNS on → tnlXrayPrepareRouted
// (ApplyWithFiles with FakeDNS, then xrayconf.Prepare) → Xray's loader and
// core.New. The routed config is kept as it is except where the test must
// see or stand in for the network:
//   - the "proxy" outbound becomes a freedom redirected to a local listener;
//   - the domestic resolver (DoU 77.88.8.8, pinned to direct) is moved to a
//     local DNS server on 127.0.0.1 (its server entry and its pin rule), which
//     answers every A query with 127.0.0.1 and records the names asked;
//   - the direct outbound is left as Apply wrote it and dials for real, on
//     loopback: the name it is given resolves to 127.0.0.1, where a listener
//     waits.
//
// Proved, per Xray's own server selection (app/dns sortClients, serialQuery),
// not assumed:
//   (a) a query arriving as the system's does (UDP to port 53 → Prepare's
//       rule → the dns outbound, FakeEnable): a direct-list name now gets a
//       FAKE address (fakedns is first and its domains hold the direct list,
//       so it matches first and answers); a proxy-list name and a name on no
//       list get fake ones; a dns.hosts name its static address;
//   (b) a connection to a direct-list name's fake address is routed direct by
//       the name; with the provider's direct freedom carrying settings (so
//       UseIP, as Happ writes it), freedom resolves the name through Xray's
//       DNS module — the domestic resolver is asked (recorded), fakedns
//       skipped — and dials that real address (the listener on 127.0.0.1 gets
//       the connection; a fake 198.18.x.x would reach nothing); with a direct
//       freedom without settings (no UseIP, Happ's own template), freedom
//       dials the name itself and Xray's DNS module is not asked;
//   (c) a connection to a proxy-list name's or an unlisted name's fake
//       address goes to proxy (by name; the profile is global);
//   (d) Xray's own lookups (FakeEnable false) never get a fake address.
// Not checked (needs the network or a utun): the remote DoH resolver's real
// answers (its connection is closed here), the tun inbound itself (the
// sniffing request is built from its settings), and pkg/xray's dialer: on
// iOS a name freedom dials itself (no UseIP) goes to pkg/xray's systemDialer,
// which resolves it over the physical network's resolvers
// (extension_dns.go lookupDestination); with UseIP it is handed an IP and
// only binds the socket (sockets.go systemDialer.Dial), and if Xray's lookup
// fails, UseIP (not ForceIP) still hands it the name (transport/internet
// DialSystem).

func fakeBody(directSettings bool) string {
	direct := `{"tag": "direct", "protocol": "freedom"}`
	if directSettings {
		direct = `{"tag": "direct", "protocol": "freedom", "settings": {}}`
	}
	return `[{
  "remarks": "FakeDNS",
  "inbounds": [{"tag": "socks", "port": 10808, "listen": "127.0.0.1", "protocol": "socks",
    "settings": {"udp": true}, "sniffing": {"enabled": true, "destOverride": ["http", "tls"], "domainsExcluded": ["localhost"]}}],
  "outbounds": [
    {"tag": "proxy", "protocol": "vless",
     "settings": {"vnext": [{"address": "nl1.example.net", "port": 443,
       "users": [{"id": "5783a3e7-e373-51cd-8642-c83782b807c5", "encryption": "none"}]}]},
     "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "nl1.example.net"}}},
    ` + direct + `,
    {"tag": "block", "protocol": "blackhole"}
  ],
  "dns": {"servers": ["1.1.1.1"]}
}]`
}

func fakeProfile() string { return fakeProfileWith(true) }

// fakeProfileWith is the test's profile with its FakeDNS flag as given.
func fakeProfileWith(fake bool) string {
	return obj(
		"Name", "FakeDNS",
		"GlobalProxy", true,
		"RemoteDNSType", "DoH", "RemoteDNSDomain", "https://8.8.8.8/dns-query", "RemoteDNSIP", "8.8.8.8",
		"DomesticDNSType", "DoU", "DomesticDNSIP", "77.88.8.8",
		"DnsHosts", obj("hosts.example", "192.0.2.10"),
		"DirectSites", strs("domain:direct.example", "full:localhost"),
		"ProxySites", strs("domain:proxied.example"),
		"DomainStrategy", "IPIfNonMatch",
		"FakeDNS", fake,
	).String()
}

// probeListener accepts TCP connections and passes on the first bytes of
// each that start with "PROBE "; anything else (the DoH client's TLS hello)
// is closed.
type probeListener struct {
	ln   gonet.Listener
	seen chan string
}

func newProbe(t *testing.T) *probeListener {
	t.Helper()
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &probeListener{ln: ln, seen: make(chan string, 16)}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
				b := make([]byte, 64)
				n, _ := io.ReadAtLeast(c, b, 1)
				if line := string(b[:n]); strings.HasPrefix(line, "PROBE ") {
					p.seen <- strings.TrimSpace(line)
				}
			}()
		}
	}()
	return p
}

func (p *probeListener) port() int { return p.ln.Addr().(*gonet.TCPAddr).Port }

func (p *probeListener) wait(t *testing.T, want, what string) {
	t.Helper()
	select {
	case got := <-p.seen:
		if got != want {
			t.Errorf("%s got %q, want %q", what, got, want)
		}
	case <-time.After(10 * time.Second):
		t.Errorf("%q never reached %s", want, what)
	}
}

// localDNS answers every A query on 127.0.0.1 (a free UDP port) with
// 127.0.0.1 and records the names asked.
type localDNS struct {
	pc    gonet.PacketConn
	mu    sync.Mutex
	asked []string
}

func newLocalDNS(t *testing.T) *localDNS {
	t.Helper()
	pc, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &localDNS{pc: pc}
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(b[:n]) != nil || len(m.Questions) == 0 {
				continue
			}
			q := m.Questions[0]
			d.mu.Lock()
			d.asked = append(d.asked, strings.TrimSuffix(q.Name.String(), ".")+"/"+q.Type.String())
			d.mu.Unlock()
			m.Header.Response = true
			m.Header.RCode = dnsmessage.RCodeSuccess
			if q.Type == dnsmessage.TypeA {
				m.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}},
				}}
			}
			m.Additionals = nil
			if out, err := m.Pack(); err == nil {
				_, _ = pc.WriteTo(out, addr)
			}
		}
	}()
	return d
}

func (d *localDNS) port() int { return d.pc.LocalAddr().(*gonet.UDPAddr).Port }

func (d *localDNS) wasAsked(name string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, a := range d.asked {
		if strings.HasPrefix(a, name+"/") {
			return true
		}
	}
	return false
}

func dnsQuery(t *testing.T, name string, id uint16) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// fakeXray is the routed config of fakeBody(directSettings) and fakeProfile
// running in Xray, with the stand-ins described above.
type fakeXray struct {
	inst     *core.Instance
	rev0     dns.FakeDNSEngineRev0
	client   dns.Client
	sniffing session.SniffingRequest
	cfg      map[string]any
}

func startFakeXray(t *testing.T, directSettings bool, proxyPort, dnsPort int) *fakeXray {
	t.Helper()
	return startFakeXrayWith(t, fakeBody(directSettings), fakeProfile(), false, directSettings, proxyPort, dnsPort)
}

// startFakeXrayWith runs body with profile; fromConfig: FakeDNS is expected
// on because the body has it by itself (the profile's flag then off).
func startFakeXrayWith(t *testing.T, body, profile string, fromConfig, directSettings bool, proxyPort, dnsPort int) *fakeXray {
	t.Helper()
	// The bridge path: ipv6 false (the iOS VLESS path's TUN is IPv4-only).
	ri := RoutingInput{Profile: mustProfile(t, profile).JSON()}
	var rr RoutedResult
	if err := json.Unmarshal([]byte(PrepareRoutedJSON(body, 0, "", mustJSON(t, ri))), &rr); err != nil {
		t.Fatal(err)
	}
	if rr.Error != "" || !rr.Routing.Applied || rr.Routing.FakeDNSWanted == fromConfig || !rr.Routing.FakeDNSApplied ||
		rr.Routing.FakeDNSFromConfig != fromConfig || rr.Routing.FakeDNSIgnored {
		t.Fatalf("routing = %+v (%s)", rr.Routing, rr.Error)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(rr.Config), &cfg); err != nil {
		t.Fatal(err)
	}
	// Happ's layout after Prepare: what pkg/xrayconf/fakedns_test.go expects of
	// a FakeDNS config, with Happ's server and pool.
	tun := cfg["inbounds"].([]any)[0].(map[string]any)
	sn := tun["sniffing"].(map[string]any)
	assertJSON(t, `{"enabled": true, "destOverride": ["http", "tls", "quic", "fakedns"], "metadataOnly": false, "routeOnly": false}`, sn)
	if tun["protocol"] != "tun" {
		t.Fatalf("tun = %v", tun)
	}
	assertJSON(t, `[{"ipPool": "198.18.0.0/15", "poolSize": 10000}]`, cfg["fakedns"])
	servers := cfg["dns"].(map[string]any)["servers"].([]any)
	assertJSON(t, `{"address": "fakedns", "domains": ["domain:proxied.example", "domain:direct.example", "full:localhost"]}`, servers[0])
	if len(servers) != 3 {
		t.Fatalf("dns servers = %v", servers)
	}
	rules := cfg["routing"].(map[string]any)["rules"].([]any)
	if first := rules[0].(map[string]any); first["port"] != "53" || first["outboundTag"] != "dns-out" {
		t.Fatalf("first rule = %v", first)
	}
	direct := map[string]any{}
	for _, o := range cfg["outbounds"].([]any) {
		if m := o.(map[string]any); m["tag"] == "direct" {
			direct = m
		}
	}
	if directSettings {
		assertJSON(t, `{"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIP"}}`, direct)
	} else {
		assertJSON(t, `{"tag": "direct", "protocol": "freedom"}`, direct)
	}

	// The stand-ins.
	for _, o := range cfg["outbounds"].([]any) {
		if m := o.(map[string]any); m["tag"] == "proxy" {
			delete(m, "streamSettings")
			m["protocol"] = "freedom"
			m["settings"] = map[string]any{"redirect": "127.0.0.1:" + strconv.Itoa(proxyPort)}
		}
	}
	moved := false
	for _, s := range servers {
		if m, ok := s.(map[string]any); ok && m["address"] == "77.88.8.8" {
			m["address"], m["port"], moved = "127.0.0.1", dnsPort, true
		}
	}
	if !moved {
		t.Fatalf("no domestic DoU server in %v", servers)
	}
	for _, r := range rules {
		m := r.(map[string]any)
		if ips, ok := m["ip"].([]any); ok && len(ips) == 1 && ips[0] == "77.88.8.8" {
			m["ip"] = []any{"127.0.0.1"}
		}
	}

	conf, err := xrayconf.EnforceLog([]byte(mustJSON(t, cfg)), "error")
	if err != nil {
		t.Fatal(err)
	}
	pb, err := serial.LoadJSONConfig(bytes.NewReader(conf))
	if err != nil {
		t.Fatalf("Xray refuses the FakeDNS config: %v", err)
	}
	inst, err := core.New(pb)
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	t.Cleanup(func() { inst.Close() })
	// Started one by one: the tun inbound cannot start on the host.
	engine := inst.GetFeature((*dns.FakeDNSEngine)(nil)).(dns.FakeDNSEngine)
	client := inst.GetFeature(dns.ClientType()).(dns.Client)
	for _, f := range []interface{ Start() error }{engine, client, inst.GetFeature(outbound.ManagerType()).(outbound.Manager)} {
		if err := f.Start(); err != nil {
			t.Fatalf("start: %v", err)
		}
	}
	return &fakeXray{
		inst: inst, rev0: engine.(dns.FakeDNSEngineRev0), client: client, cfg: cfg,
		sniffing: session.SniffingRequest{Enabled: true, OverrideDestinationForProtocol: toStrings(sn["destOverride"])},
	}
}

// ask sends a DNS query the way the system's arrives: UDP to port 53.
func (x *fakeXray) ask(t *testing.T, name string, id uint16) net.Address {
	t.Helper()
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "socks"})
	conn, err := core.Dial(ctx, x.inst, net.UDPDestination(net.ParseAddress("1.1.1.1"), 53))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(dnsQuery(t, name, id)); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	raw := make([]byte, 1500)
	n, err := conn.Read(raw)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(raw[:n]); err != nil || len(m.Answers) == 0 {
		t.Fatalf("%s: no answer (%v)", name, err)
	}
	a := m.Answers[0].Body.(*dnsmessage.AResource).A
	return net.IPAddress(a[:])
}

// connect opens a TCP connection to dest as the tun would (sniffing as the
// tun's) and writes probe.
func (x *fakeXray) connect(t *testing.T, dest net.Destination, probe string) {
	t.Helper()
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "socks"})
	ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: x.sniffing})
	conn, err := core.Dial(ctx, x.inst, dest)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := conn.Write([]byte(probe)); err != nil {
		t.Fatal(err)
	}
}

func (x *fakeXray) fakeFor(t *testing.T, addr net.Address, name string) {
	t.Helper()
	if !x.rev0.IsIPInIPPool(addr) || x.rev0.GetDomainFromFakeDNS(addr) != name {
		t.Fatalf("%s → %v, not a fake address for it", name, addr)
	}
}

func TestFakeDNSInRealXray(t *testing.T) {
	proxyProbe, directProbe, domestic := newProbe(t), newProbe(t), newLocalDNS(t)
	x := startFakeXray(t, true, proxyProbe.port(), domestic.port())

	// (a) Through the dns outbound.
	directFake := x.ask(t, "api.direct.example", 1)
	x.fakeFor(t, directFake, "api.direct.example")
	if domestic.wasAsked("api.direct.example") {
		t.Error("(a) the domestic resolver was asked although fakedns answered first")
	}
	proxiedFake := x.ask(t, "www.proxied.example", 2)
	x.fakeFor(t, proxiedFake, "www.proxied.example")
	unlistedFake := x.ask(t, "anything.example.org", 3)
	x.fakeFor(t, unlistedFake, "anything.example.org")
	if hosted := x.ask(t, "hosts.example", 4); hosted.String() != "192.0.2.10" {
		t.Errorf("(a) a dns.hosts name → %v, want 192.0.2.10", hosted)
	}

	// (b) Direct by name; UseIP: the domestic resolver's real address dialed.
	x.connect(t, net.TCPDestination(directFake, net.Port(directProbe.port())), "PROBE direct")
	directProbe.wait(t, "PROBE direct", "(b) the direct outbound's real address")
	if !domestic.wasAsked("api.direct.example") {
		t.Error("(b) UseIP did not ask the domestic resolver")
	}

	// (c) Proxy-list and unlisted names: proxy, by name.
	x.connect(t, net.TCPDestination(proxiedFake, 443), "PROBE proxied")
	proxyProbe.wait(t, "PROBE proxied", "(c) proxy")
	x.connect(t, net.TCPDestination(unlistedFake, 443), "PROBE unlisted")
	proxyProbe.wait(t, "PROBE unlisted", "(c) proxy")

	// (d) Xray's own lookups: fakedns skipped.
	ips, _, err := x.client.LookupIP("other.direct.example", dns.IPOption{IPv4Enable: true})
	if err != nil || len(ips) != 1 || ips[0].String() != "127.0.0.1" {
		t.Errorf("(d) own lookup of a direct-list name = %v, %v; want the domestic resolver's 127.0.0.1", ips, err)
	}
	for _, name := range []string{"www.proxied.example", "anything.example.org"} {
		ips, _, _ := x.client.LookupIP(name, dns.IPOption{IPv4Enable: true})
		for _, ip := range ips {
			if x.rev0.IsIPInIPPool(net.IPAddress(ip)) {
				t.Errorf("(d) own lookup of %s got the fake %v", name, ip)
			}
		}
	}
	// With FakeEnable, as the dns outbound asks, a name is fake.
	if ips, _, err := x.client.LookupIP("www.proxied.example", dns.IPOption{IPv4Enable: true, FakeEnable: true}); err != nil || len(ips) != 1 || !x.rev0.IsIPInIPPool(net.IPAddress(ips[0])) {
		t.Errorf("FakeEnable lookup = %v, %v", ips, err)
	}
}

// (b) without UseIP: a direct freedom without settings (Happ's template's)
// dials the name itself; Xray's DNS module is not asked for it.
func TestFakeDNSDirectWithoutSettingsDialsTheName(t *testing.T) {
	proxyProbe, directProbe, domestic := newProbe(t), newProbe(t), newLocalDNS(t)
	x := startFakeXray(t, false, proxyProbe.port(), domestic.port())
	fake := x.ask(t, "localhost", 1)
	x.fakeFor(t, fake, "localhost")
	x.connect(t, net.TCPDestination(fake, net.Port(directProbe.port())), "PROBE direct")
	directProbe.wait(t, "PROBE direct", "the direct outbound (the host's own resolver for localhost)")
	if domestic.wasAsked("localhost") {
		t.Error("Xray's DNS module was asked without UseIP")
	}
}

// The server's own FakeDNS with the profile's flag off (the panel of
// 2026-12-13): FakeDNS stays on, in Happ's layout. A name only the
// provider's fakedns entry listed (its domains are not kept) still gets a
// fake address, through the fallback; connections are routed by name.
func TestFakeDNSFromTheConfigInRealXray(t *testing.T) {
	body := strings.Replace(fakeBody(true), `"dns": {"servers": ["1.1.1.1"]}`,
		`"dns": {"servers": [{"address": "fakedns", "domains": ["domain:streaming.example"], "skipFallback": true}, "1.1.1.1", "8.8.8.8"]},
  "fakedns": {"ipPool": "198.18.0.0/15", "poolSize": 65535}`, 1)
	body = strings.Replace(body, `"destOverride": ["http", "tls"]`, `"destOverride": ["fakedns", "http", "tls", "quic"]`, 1)
	if !strings.Contains(body, "streaming.example") || !strings.Contains(body, `["fakedns", "http"`) {
		t.Fatal("the body was not rewritten")
	}
	proxyProbe, directProbe, domestic := newProbe(t), newProbe(t), newLocalDNS(t)
	x := startFakeXrayWith(t, body, fakeProfileWith(false), true, true, proxyProbe.port(), domestic.port())

	streaming := x.ask(t, "www.streaming.example", 1)
	x.fakeFor(t, streaming, "www.streaming.example")
	proxied := x.ask(t, "www.proxied.example", 2)
	x.fakeFor(t, proxied, "www.proxied.example")
	direct := x.ask(t, "api.direct.example", 3)
	x.fakeFor(t, direct, "api.direct.example")

	x.connect(t, net.TCPDestination(proxied, 443), "PROBE proxied")
	proxyProbe.wait(t, "PROBE proxied", "proxy")
	x.connect(t, net.TCPDestination(streaming, 443), "PROBE streaming")
	proxyProbe.wait(t, "PROBE streaming", "proxy (unlisted in the profile, global)")
	x.connect(t, net.TCPDestination(direct, net.Port(directProbe.port())), "PROBE direct")
	directProbe.wait(t, "PROBE direct", "the direct outbound's real address")
}

// The routing input's ipv6 and fake_pool_size, through the bridge path, and
// the routed object's FakeDNS keys; each config loads in Xray.
func TestPrepareRoutedFakePool(t *testing.T) {
	p := jsonString(mustProfile(t, fakeProfile()).JSON())
	body := fakeBody(true)
	for _, c := range []struct {
		name    string
		routing string
		pool    string
	}{
		{"default", `{"profile":` + p + `}`, `[{"ipPool":"198.18.0.0/15","poolSize":10000}]`},
		{"ipv6 false", `{"profile":` + p + `,"ipv6":false,"fake_pool_size":0}`, `[{"ipPool":"198.18.0.0/15","poolSize":10000}]`},
		{"ipv6", `{"profile":` + p + `,"ipv6":true}`, `[{"ipPool":"198.18.0.0/15","poolSize":5000},{"ipPool":"2001:2::/48","poolSize":5000}]`},
		{"smaller", `{"profile":` + p + `,"fake_pool_size":4096}`, `[{"ipPool":"198.18.0.0/15","poolSize":4096}]`},
		{"smaller ipv6", `{"profile":` + p + `,"ipv6":true,"fake_pool_size":4095}`, `[{"ipPool":"198.18.0.0/15","poolSize":2048},{"ipPool":"2001:2::/48","poolSize":2048}]`},
		// Capped at 65535 here, then at Prepare's max_fake_pool (10000 by default).
		{"capped", `{"profile":` + p + `,"fake_pool_size":1000000}`, `[{"ipPool":"198.18.0.0/15","poolSize":10000}]`},
		{"negative", `{"profile":` + p + `,"fake_pool_size":-5}`, `[{"ipPool":"198.18.0.0/15","poolSize":10000}]`},
	} {
		var rr RoutedResult
		raw := PrepareRoutedJSON(body, 0, "", c.routing)
		if err := json.Unmarshal([]byte(raw), &rr); err != nil {
			t.Fatal(err)
		}
		if rr.Error != "" || !rr.Routing.Applied || !rr.Routing.FakeDNSWanted || !rr.Routing.FakeDNSApplied || rr.Routing.FakeDNSIgnored {
			t.Fatalf("%s: routing = %+v (%s)", c.name, rr.Routing, rr.Error)
		}
		if !strings.Contains(raw, `"fake_dns_ignored":false`) {
			t.Errorf("%s: fake_dns_ignored is not written as false", c.name)
		}
		var cfg map[string]any
		_ = json.Unmarshal([]byte(rr.Config), &cfg)
		assertJSON(t, c.pool, cfg["fakedns"])
		pb, err := serial.LoadJSONConfig(strings.NewReader(rr.Config))
		if err != nil {
			t.Fatalf("%s: Xray refuses it: %v", c.name, err)
		}
		inst, err := core.New(pb)
		if err != nil {
			t.Fatalf("%s: core.New: %v", c.name, err)
		}
		inst.Close()
	}

	// A profile without FakeDNS: wanted and applied false.
	off := mustProfile(t, fakeProfile())
	off.FakeDNS = false
	var rr RoutedResult
	raw := PrepareRoutedJSON(body, 0, "", mustJSON(t, RoutingInput{Profile: off.JSON(), FakePoolSize: 4096}))
	_ = json.Unmarshal([]byte(raw), &rr)
	if !rr.Routing.Applied || rr.Routing.FakeDNSWanted || rr.Routing.FakeDNSApplied || strings.Contains(rr.Config, "fakedns") {
		t.Fatalf("FakeDNS off: %+v", rr.Routing)
	}
}

func toStrings(v any) []string {
	var out []string
	for _, e := range v.([]any) {
		out = append(out, e.(string))
	}
	return out
}
