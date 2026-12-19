// wgkeybot (not upstream).

package happrouting

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dns/fakedns"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"

	"github.com/wgkeybot/windows/pkg/happrouting/geodat"
	"github.com/wgkeybot/windows/pkg/xrayconf"
)

// Heap of a config whose rules read real geo codes, loaded from cut files
// against full ones. Opt-in: HAPPROUTING_GEO_DIR names a directory holding a
// real geosite.dat and geoip.dat (read only; nothing is downloaded). Each
// load runs in a child process of the test binary, so Xray's matcher cache
// and the other loads do not touch the numbers.
//
//	HAPPROUTING_GEO_DIR=/path/to/assets go test -run TestMeasureGeoHeap -v ./pkg/happrouting/

var measureSites = []string{"geosite:category-ads-all", "geosite:category-ru", "geosite:private", "geosite:google", "geosite:youtube", "geosite:telegram"}
var measureIPs = []string{"geoip:private", "geoip:ru", "geoip:telegram"}

func TestMeasureGeoHeap(t *testing.T) {
	src := os.Getenv("HAPPROUTING_GEO_DIR")
	if src == "" {
		t.Skip("HAPPROUTING_GEO_DIR not set")
	}
	for _, f := range []string{GeoSite, GeoIP} {
		if !nonEmpty(filepath.Join(src, f)) {
			t.Skipf("no %s in HAPPROUTING_GEO_DIR", f)
		}
	}
	variants := []struct {
		name  string
		sites []string
	}{
		{"9 codes (with category-ads-all)", measureSites},
		{"8 codes (without category-ads-all)", measureSites[1:]},
	}
	for _, v := range variants {
		p := &Profile{
			Name: "measure", GlobalProxy: true, RouteOrder: DefaultOrder, DomainStrategy: "AsIs", UseChunkFiles: true,
			DirectSites: v.sites[1:], BlockSites: v.sites[:1], DirectIP: measureIPs,
			RemoteDNS: &DNSServer{Type: DoU, IP: "8.8.8.8"},
		}
		wanted := WantedCodes(p, e2eBody)
		cfg := decodeConfig(t, strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(e2eBody), "["), "]"))
		delete(cfg["routing"].(map[string]any), "rules") // the e2e own rule reads a test-only code
		applied := Apply(cfg, p)
		body, err := marshal([]any{applied})
		if err != nil {
			t.Fatal(err)
		}
		res := xrayconf.Prepare(body, 0, xrayconf.Options{LogLevel: "error"})
		if res.Error != "" {
			t.Fatal(res.Error)
		}
		work := t.TempDir()
		cfgPath := filepath.Join(work, "config.json")
		if err := os.WriteFile(cfgPath, []byte(res.Config), 0o600); err != nil {
			t.Fatal(err)
		}

		// Full: the real files, linked in read-only (symlinks).
		fullDir := filepath.Join(work, "full")
		cutDir := filepath.Join(work, "cut")
		for _, d := range []string{fullDir, cutDir} {
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		var sizes []string
		for _, f := range []string{GeoSite, GeoIP} {
			orig := filepath.Join(src, f)
			if err := os.Symlink(orig, filepath.Join(fullDir, f)); err != nil {
				t.Fatal(err)
			}
			in, err := os.Open(orig)
			if err != nil {
				t.Fatal(err)
			}
			fi, _ := in.Stat()
			out, err := os.Create(filepath.Join(cutDir, f))
			if err != nil {
				t.Fatal(err)
			}
			bw := bufio.NewWriterSize(out, geodat.BufferSize)
			started := time.Now()
			o := geodat.Cut(in, fi.Size(), want(wanted[f]), bw)
			if err := bw.Flush(); err != nil {
				t.Fatal(err)
			}
			out.Close()
			in.Close()
			if !o.OK {
				t.Fatalf("%s: %s", f, o.Detail)
			}
			sizes = append(sizes, fmt.Sprintf("%s %d → %d bytes (%d of %d codes, %d entries, cut in %v)",
				f, fi.Size(), o.Written, len(o.Found), len(wanted[f]), o.Entries, time.Since(started).Round(time.Millisecond)))
		}
		t.Logf("%s: %s", v.name, strings.Join(sizes, "; "))
		for _, dir := range []string{fullDir, cutDir} {
			t.Logf("  %s: %s", filepath.Base(dir), runMeasureChild(t, dir, cfgPath))
		}
	}
}

func runMeasureChild(t *testing.T, assetDir, cfgPath string) string {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestMeasureChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), "HAPPROUTING_MEASURE_ASSETS="+assetDir, "HAPPROUTING_MEASURE_CONFIG="+cfgPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if i := strings.Index(line, "MEASURE "); i >= 0 {
			return line[i+len("MEASURE "):]
		}
	}
	t.Fatalf("child said nothing:\n%s", out)
	return ""
}

// TestMeasureChild is the child of TestMeasureGeoHeap: it loads one config
// (Xray's JSON loader, where geo codes are checked, and core.New, where the
// matchers are built) and reports the heap.
func TestMeasureChild(t *testing.T) {
	assets, cfgPath := os.Getenv("HAPPROUTING_MEASURE_ASSETS"), os.Getenv("HAPPROUTING_MEASURE_CONFIG")
	if assets == "" || cfgPath == "" {
		t.Skip("run by TestMeasureGeoHeap")
	}
	cfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(platform.AssetLocation, assets)
	cfg, err = xrayconf.EnforceLog(cfg, "error")
	if err != nil {
		t.Fatal(err)
	}

	// Peak: the live heap objects sampled every millisecond while loading.
	sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	var peak atomic.Uint64
	done := make(chan struct{})
	go func() {
		s := make([]metrics.Sample, 1)
		copy(s, sample)
		for {
			select {
			case <-done:
				return
			default:
			}
			metrics.Read(s)
			if v := s[0].Value.Uint64(); v > peak.Load() {
				peak.Store(v)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	started := time.Now()
	pb, err := serial.LoadJSONConfig(bytes.NewReader(cfg))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	inst, err := core.New(pb)
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	elapsed := time.Since(started)
	close(done)
	runtime.GC()
	runtime.ReadMemStats(&after)
	_ = inst // kept alive across the measurement
	mb := func(b uint64) string { return fmt.Sprintf("%.2f MB", float64(b)/(1<<20)) }
	line, _ := json.Marshal(map[string]string{
		"heap_inuse_after_load": mb(after.HeapInuse - min(after.HeapInuse, before.HeapInuse)),
		"heap_alloc_after_load": mb(after.HeapAlloc - min(after.HeapAlloc, before.HeapAlloc)),
		"peak_heap_objects":     mb(peak.Load() - min(peak.Load(), before.HeapAlloc)),
		"allocated_during_load": mb(after.TotalAlloc - before.TotalAlloc),
		"load_time":             elapsed.Round(time.Millisecond).String(),
	})
	runtime.KeepAlive(inst)
	inst.Close()
	fmt.Println("MEASURE " + string(line))
}

// Heap held by Xray's fakedns pool (app/dns/fakedns Holder: an LRU of name →
// fake address, two sync.Maps and a list) per name it has handed out, filled
// with N distinct names, measured in a child process each (HeapAlloc after
// GC, before and after the fill). Opt-in, it takes minutes: Xray picks a new
// address from the clock and steps past taken ones, so a tight loop of
// inserts within one millisecond walks every address handed out in it.
//
//	HAPPROUTING_FAKEPOOL=1 go test -run TestMeasureFakePool -v -timeout 30m ./pkg/happrouting/
func TestMeasureFakePool(t *testing.T) {
	if os.Getenv("HAPPROUTING_FAKEPOOL") == "" {
		t.Skip("opt-in: HAPPROUTING_FAKEPOOL=1")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ n, nameLen int }{{4096, 20}, {FakePoolSize, 20}, {FakePoolSize, 64}, {FakePoolSize, 253}, {32768, 20}, {FakePoolSizeMax, 20}, {FakePoolSizeMax, 64}, {FakePoolSizeMax, 253}} {
		cmd := exec.Command(exe, "-test.run=^TestMeasureFakePoolChild$", "-test.v")
		cmd.Env = append(os.Environ(), "HAPPROUTING_FAKEPOOL=",
			fmt.Sprintf("HAPPROUTING_FAKEPOOL_N=%d", c.n), fmt.Sprintf("HAPPROUTING_FAKEPOOL_LEN=%d", c.nameLen))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("child: %v\n%s", err, out)
		}
		for _, line := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(line, "FAKEPOOL ") {
				t.Log(line)
			}
		}
	}
}

func TestMeasureFakePoolChild(t *testing.T) {
	var n, nameLen int
	if _, err := fmt.Sscan(os.Getenv("HAPPROUTING_FAKEPOOL_N"), &n); err != nil {
		t.Skip("child of TestMeasureFakePool")
	}
	if _, err := fmt.Sscan(os.Getenv("HAPPROUTING_FAKEPOOL_LEN"), &nameLen); err != nil || nameLen < 20 {
		t.Fatal("HAPPROUTING_FAKEPOOL_LEN")
	}
	h, err := fakedns.NewFakeDNSHolderConfigOnly(&fakedns.FakeDnsPool{IpPool: FakePoolV4, LruSize: FakePoolSizeMax})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Start(); err != nil {
		t.Fatal(err)
	}
	// Names made up front, so their own bytes count (the pool keeps them) but
	// building them does not.
	pad := strings.Repeat("a", nameLen-20)
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("%s%08d.example.com", pad, i)
	}
	heap := func() uint64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	namesBytes := uint64(n * (16 + nameLen))
	before := heap()
	start := time.Now()
	for _, name := range names {
		h.GetFakeIPForDomain3(name, true, false)
	}
	took := time.Since(start)
	names = nil
	after := heap()
	runtime.KeepAlive(h)
	// The names now live only in the pool: their bytes are part of its cost.
	held := after + namesBytes - before
	fmt.Printf("FAKEPOOL {\"names\":%d,\"name_len\":%d,\"held_bytes\":%d,\"bytes_per_name\":%d,\"fill\":%q}\n",
		n, nameLen, held, held/uint64(n), took.Round(time.Millisecond).String())
}
