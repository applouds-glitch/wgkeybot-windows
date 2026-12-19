// wgkeybot (not upstream).

package xrayconf

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf/serial"
	xdns "github.com/xtls/xray-core/proxy/dns"
	"github.com/xtls/xray-core/proxy/tun"

	_ "github.com/wgkeybot/windows/pkg/xraydistro"
)

// The rewritten config is one Xray-core accepts: its own JSON loader builds
// it, core.New wires every feature (without Start, which would open the TUN),
// and the tun inbound has registered the counters wgXrayStatus reads. The
// core is the library's own (xraydistro), so a protocol or transport left out
// of the distro list would fail here.
func TestPreparedConfigLoadsInXray(t *testing.T) {
	res := Prepare([]byte("["+providerConfig+"]"), 0, Options{MTU: 1400, LogLevel: "error"})
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	cfg, err := EnforceLog([]byte(res.Config), "error")
	if err != nil {
		t.Fatal(err)
	}
	pb, err := serial.LoadJSONConfig(bytes.NewReader(cfg))
	if err != nil {
		t.Fatalf("Xray refuses the config: %v", NewRedactor(cfg).Redact(err.Error()))
	}
	if len(pb.Inbound) != 1 || pb.Inbound[0].Tag != "socks" {
		t.Fatalf("inbounds = %v", pb.Inbound)
	}
	msg, err := pb.Inbound[0].ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	tc, ok := msg.(*tun.Config)
	if !ok || tc.MTU != 1400 {
		t.Fatalf("inbound settings = %T %v", msg, msg)
	}
	if len(pb.Outbound) != 4 {
		t.Errorf("outbounds = %d, want 4", len(pb.Outbound))
	}

	inst, err := core.New(pb)
	if err != nil {
		t.Fatalf("core.New: %v", NewRedactor(cfg).Redact(err.Error()))
	}
	defer inst.Close()
	sm, ok := inst.GetFeature(stats.ManagerType()).(stats.Manager)
	if !ok {
		t.Fatal("no stats manager")
	}
	for _, dir := range []string{"uplink", "downlink"} {
		if sm.GetCounter("inbound>>>socks>>>traffic>>>"+dir) == nil {
			t.Errorf("tun %s counter not registered", dir)
		}
	}
}

// Xray's own errors quote config values; the Redactor takes them out.
func TestXrayErrorsAreRedacted(t *testing.T) {
	bad := strings.Replace(providerConfig, `"publicKey": "`+testPublicKey+`"`, `"publicKey": "`+testPublicKey+`!!"`, 1)
	res := Prepare([]byte(bad), 0, Options{})
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	_, err := serial.LoadJSONConfig(strings.NewReader(res.Config))
	if err == nil {
		t.Fatal("a broken REALITY key was accepted")
	}
	if !strings.Contains(err.Error(), testPublicKey) {
		t.Logf("Xray's error does not quote the key this time: %s", NewRedactor([]byte(res.Config)).Redact(err.Error()))
	}
	got := NewRedactor([]byte(res.Config)).Redact(err.Error())
	for _, secret := range []string{testPublicKey, testUUID, testShortID} {
		if strings.Contains(got, secret) {
			t.Errorf("redacted error still holds a secret: %s", got)
		}
	}
}

// loadPrepared runs Prepare on body and builds the result in Xray (without
// Start), returning the built config and the instance.
func loadPrepared(t *testing.T, body string) (*core.Config, *core.Instance) {
	t.Helper()
	res := Prepare([]byte(body), 0, Options{LogLevel: "error"})
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	pb, err := serial.LoadJSONConfig(strings.NewReader(res.Config))
	if err != nil {
		t.Fatalf("Xray refuses the config: %v", NewRedactor([]byte(res.Config)).Redact(err.Error()))
	}
	inst, err := core.New(pb)
	if err != nil {
		t.Fatalf("core.New: %v", NewRedactor([]byte(res.Config)).Redact(err.Error()))
	}
	t.Cleanup(func() { inst.Close() })
	return pb, inst
}

// dnsUserLevel is the userLevel Xray built for the outbound under tag.
func dnsUserLevel(t *testing.T, pb *core.Config, tag string) uint32 {
	t.Helper()
	for _, o := range pb.Outbound {
		if o.Tag != tag {
			continue
		}
		msg, err := o.ProxySettings.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		dc, ok := msg.(*xdns.Config)
		if !ok {
			t.Fatalf("outbound %s settings = %T", tag, msg)
		}
		return dc.UserLevel
	}
	t.Fatalf("no outbound %s", tag)
	return 0
}

// The dns outbound's level, as Xray builds it: connIdle 10 s, and every other
// field the default that level 0 has (Xray fills what the level leaves out).
// Level 0 itself, the tun's, is untouched.
func TestDNSFlowLevelInXray(t *testing.T) {
	pb, inst := loadPrepared(t, `{"dns":{"servers":["1.1.1.1"]},
	  "outbounds":[{"tag":"proxy","protocol":"freedom"}],
	  "policy":{"levels":{"1":{"connIdle":30}}}}`)
	if got := dnsUserLevel(t, pb, "dns-out"); got != dnsFlowLevel {
		t.Fatalf("dns outbound userLevel = %d, want %d", got, dnsFlowLevel)
	}
	pm, ok := inst.GetFeature(policy.ManagerType()).(policy.Manager)
	if !ok {
		t.Fatal("no policy manager")
	}
	l0 := pm.ForLevel(0)
	if l0 != policy.SessionDefault() {
		t.Errorf("level 0 = %+v, want Xray's default %+v", l0, policy.SessionDefault())
	}
	if l0.Timeouts.ConnectionIdle != 300*time.Second {
		t.Errorf("level 0 connIdle = %v", l0.Timeouts.ConnectionIdle)
	}
	ln := pm.ForLevel(dnsFlowLevel)
	if ln.Timeouts.ConnectionIdle != dnsFlowConnIdle*time.Second {
		t.Errorf("dns level connIdle = %v, want %ds", ln.Timeouts.ConnectionIdle, dnsFlowConnIdle)
	}
	want := l0
	want.Timeouts.ConnectionIdle = ln.Timeouts.ConnectionIdle
	if ln != want {
		t.Errorf("dns level = %+v, want level 0's other fields %+v", ln, want)
	}
	if ln.Timeouts.Handshake == 0 || ln.Timeouts.UplinkOnly == 0 || ln.Timeouts.DownlinkOnly == 0 || ln.Buffer.PerConnection == 0 {
		t.Errorf("dns level has a zero field: %+v", ln)
	}
	if got := pm.ForLevel(1).Timeouts.ConnectionIdle; got != 30*time.Second {
		t.Errorf("provider's level 1 connIdle = %v", got)
	}
	tc, err := pb.Inbound[0].ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	if lv := tc.(*tun.Config).UserLevel; lv != 0 {
		t.Errorf("tun inbound level = %d", lv)
	}

	// The provider's subscription: its level 0 (handshake 4) stays its own,
	// the dns outbound is the appended dns-out at our level.
	pb, inst = loadPrepared(t, "["+providerConfig+"]")
	if got := dnsUserLevel(t, pb, "dns-out"); got != dnsFlowLevel {
		t.Errorf("provider config: dns outbound userLevel = %d", got)
	}
	pm = inst.GetFeature(policy.ManagerType()).(policy.Manager)
	if l0 := pm.ForLevel(0); l0.Timeouts.Handshake != 4*time.Second || l0.Timeouts.ConnectionIdle != 300*time.Second {
		t.Errorf("provider config: level 0 = %+v", l0)
	}
	if got := pm.ForLevel(dnsFlowLevel).Timeouts.ConnectionIdle; got != dnsFlowConnIdle*time.Second {
		t.Errorf("provider config: dns level connIdle = %v", got)
	}

	// A provider's dns outbound with a level of its own keeps it.
	pb, inst = loadPrepared(t, `{"dns":{"servers":["1.1.1.1"]},
	  "outbounds":[{"tag":"proxy","protocol":"freedom"},{"tag":"dns-q","protocol":"dns","settings":{"userLevel":7}}],
	  "policy":{"levels":{"7":{"connIdle":30}}}}`)
	if got := dnsUserLevel(t, pb, "dns-q"); got != 7 {
		t.Errorf("provider's dns level = %d, want 7", got)
	}
	pm = inst.GetFeature(policy.ManagerType()).(policy.Manager)
	if got := pm.ForLevel(7).Timeouts.ConnectionIdle; got != 30*time.Second {
		t.Errorf("provider's level 7 connIdle = %v", got)
	}
}
