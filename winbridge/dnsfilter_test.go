//go:build windows

package winbridge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// The rules: what stays open is permitted above what is blocked, each IP
// version has its own, and the config's DNS servers only their version's.
func TestDNSFilterRules(t *testing.T) {
	service, err := windows.SecurityDescriptorFromString("O:SYG:SYD:(A;;CCRC;;;" + dnsClientSID + ")")
	if err != nil {
		t.Fatal(err)
	}
	servers := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")}
	rules := dnsFilterRules(42, "app", servers, service)
	blocked := false
	blocks := map[wf.LayerID]int{}
	for _, r := range rules {
		switch r.Action {
		case wf.ActionPermit:
			if blocked {
				t.Errorf("%q is added after a block", r.Name)
			}
			if r.Weight <= dnsFilterBlock || len(r.Conditions) == 0 {
				t.Errorf("%q: weight %d, %d condition(s)", r.Name, r.Weight, len(r.Conditions))
			}
		case wf.ActionBlock:
			blocked = true
			blocks[r.Layer]++
			if r.Weight >= dnsFilterPermit || len(r.Conditions) == 0 {
				t.Errorf("%q: weight %d, %d condition(s)", r.Name, r.Weight, len(r.Conditions))
			}
		}
		for _, c := range r.Conditions {
			if ip, ok := c.Value.(netip.Addr); ok && ip.Is6() != (r.Layer == wf.LayerALEAuthConnectV6) {
				t.Errorf("%q names %s", r.Name, ip)
			}
		}
	}
	if blocks[wf.LayerALEAuthConnectV4] != 5 || blocks[wf.LayerALEAuthConnectV6] != 5 {
		t.Errorf("blocks = %v, want both ports over TCP and UDP and the DNS Client service in each IP version", blocks)
	}
	// Before Windows 11 the service shares its process: the ports alone.
	for _, r := range dnsFilterRules(42, "app", servers, nil) {
		for _, c := range r.Conditions {
			if c.Field == wf.FieldALEUserID {
				t.Errorf("%q without the service", r.Name)
			}
		}
	}
}

// A config without DNS servers gets no filters: the adapter would have
// nobody to ask, and Windows no DNS at all.
func TestNoDNSFilterWithoutServers(t *testing.T) {
	if f, err := blockDNSOutsideTunnel(0, []string{"example.local", ""}); f != nil || err != nil {
		f.Close()
		t.Errorf("filters %v, err %v", f, err)
	}
}

const dialHelperEnv = "WGKEYBOT_TEST_DIAL"

// TestDialHelper is no test: TestDNSFilterBlocks runs it in a copy of this
// executable, which the filters take for another app.
func TestDialHelper(t *testing.T) {
	target := os.Getenv(dialHelperEnv)
	if target == "" {
		t.Skip("run by TestDNSFilterBlocks")
	}
	network, addr, _ := strings.Cut(target, " ")
	if network == "udp4" {
		dest, err := net.ResolveUDPAddr(network, addr)
		if err != nil {
			t.Fatal(err)
		}
		c, err := net.ListenUDP(network, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Printf("UDP local port: %d\n", c.LocalAddr().(*net.UDPAddr).Port)
		if _, err := c.WriteToUDP([]byte{0}, dest); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := sendTo(network, addr); err != nil {
		t.Fatal(err)
	}
}

// sendTo sends a datagram from the process that installed the filter.
func sendTo(network, addr string) error {
	c, err := net.DialTimeout(network, addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte{0})
	return err
}

// The real filters in the real engine: another app's DNS is refused outside
// the tunnel (here an adapter that does not exist) and everything else of it
// goes, this process asks where it likes, and closing them opens DNS again.
// The addresses are of documentation networks: nothing answers there.
func TestDNSFilterBlocks(t *testing.T) {
	const tunnel, configDNS, outside = winipcfg.LUID(1), "198.51.100.1", "192.0.2.1"
	if err := sendTo("udp4", outside+":53"); err != nil {
		t.Skipf("no IPv4 network here: %v", err)
	}
	app := filepath.Join(t.TempDir(), "another-app.exe")
	copyExecutable(t, app)
	dial := func(network, addr string) (blocked bool, out string) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, app, "-test.run=^TestDialHelper$", "-test.v")
		cmd.Env = append(os.Environ(), dialHelperEnv+"="+network+" "+addr)
		b, err := cmd.CombinedOutput()
		return err != nil, string(b)
	}
	if blocked, out := dial("udp4", outside+":53"); blocked {
		t.Fatalf("refused before the filters: %s", out)
	}

	// This computer's own DNS stays open: the test must not cut it off.
	f, err := blockDNSOutsideTunnel(tunnel, append(GetSystemDNS(), configDNS))
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Skip("the filters need an administrator")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	for _, c := range []struct {
		name, network, addr string
		blocked             bool
	}{
		{"DNS", "udp4", outside + ":53", true},
		{"DNS over TCP", "tcp4", outside + ":53", true},
		{"DoQ", "udp4", outside + ":853", true},
		{"another port", "udp4", outside + ":443", false},
		{"the config's server", "udp4", configDNS + ":53", false},
		{"loopback", "udp4", "127.0.0.1:53", false},
	} {
		// The wf event reader does not reliably return UDP drops from a
		// 32-bit process. x86 still checks rule installation and TCP blocking.
		if c.blocked && c.network == "udp4" && runtime.GOARCH == "386" {
			continue
		}
		before := time.Now().Add(-time.Second)
		blocked, out := dial(c.network, c.addr)
		// Winsock may accept a datagram even when WFP drops it. Require a
		// classify-drop event for this socket and destination in that case.
		if c.blocked && c.network == "udp4" && !blocked {
			_, portLine, ok := strings.Cut(out, "UDP local port: ")
			portText, _, _ := strings.Cut(portLine, "\n")
			port, err := strconv.ParseUint(strings.TrimSpace(portText), 10, 16)
			if !ok || err != nil || port == 0 {
				t.Fatalf("the helper did not report its UDP port: %q", out)
			}
			dest := netip.MustParseAddrPort(c.addr)
			if err := waitDNSDrop(f.session, uint16(port), dest, before); err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if blocked != c.blocked {
			t.Errorf("%s: refused %v, want %v: %s", c.name, blocked, c.blocked, out)
		}
		// Refused by the filters (WSAEACCES), not timed out.
		if c.blocked && blocked && !strings.Contains(out, windows.WSAEACCES.Error()) {
			t.Errorf("%s: failed, but not by the filters: %s", c.name, out)
		}
	}
	if err := sendTo("udp4", outside+":53"); err != nil {
		t.Errorf("the app itself is refused: %v", err)
	}

	f.Close()
	if blocked, out := dial("udp4", outside+":53"); blocked {
		t.Errorf("still refused after Close: %s", out)
	}
}

func waitDNSDrop(session *wf.Session, port uint16, dest netip.AddrPort, since time.Time) error {
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		events, err := session.DropEvents()
		if err != nil {
			return err
		}
		for _, event := range events {
			if event.IPProtocol == uint8(wf.IPProtoUDP) && event.RemoteAddr == dest &&
				event.LocalAddr.Port() == port && !event.Timestamp.Before(since) {
				return nil
			}
		}
	}
	return fmt.Errorf("no WFP drop for UDP to %s", dest)
}

func copyExecutable(t *testing.T, to string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(to)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}
