package vless

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wgkeybot/windows/pkg/happrouting"
)

// The routing profile's geo files (pkg/happrouting), kept in Dir, Xray's
// asset directory. Used "as Happ" (Android XrayConnect.route, the owner's
// call of 2026-12-13): the server's config runs as delivered, and the profile
// gives it the geo files (the server's own geosite:/geoip: rules read them,
// and Xray refuses a config whose file is not there) and its DirectIp
// addresses left out of the tunnel. This is what Swift does on iOS around the
// happrouting JSON entry points (doc.go there): plan, download the planned
// files, hand them over, keep the state.

// GeoConnectWait: how long a connect waits for a missing file a URL can
// bring (Android XrayRouting.CONNECT_WAIT_MS); then it goes on with what is
// on disk.
const GeoConnectWait = 20 * time.Second

// geoDownloadDeadline bounds one background run of downloads (Happ's three
// minutes a file, and margin for two).
const geoDownloadDeadline = 6 * time.Minute

// TunCIDR is the TUN's own IPv4 network (its address 172.19.0.1), which the
// DirectIp routes never overlap.
const TunCIDR = happrouting.DefaultTunCIDR

// GeoFiles keeps the geo files of the routing profile.
type GeoFiles struct {
	// Dir is the asset directory.
	Dir string
	// State keeps the geo state string (it names the files' URLs: kept
	// encrypted, never logged).
	State Store
	// Client downloads; nil: one of its own (geoClient).
	Client *http.Client
	// Logf takes the log lines (file names, sizes, counts); nil: none.
	Logf func(format string, args ...any)
	// Now is the clock; nil: time.Now.
	Now func() time.Time

	// mu serialises the state's read, the sync and the state's write.
	mu sync.Mutex
	// bg guards running: the background run of downloads, closed when it
	// ends; nil when none runs.
	bg      sync.Mutex
	running chan struct{}

	once   sync.Once
	client *http.Client
}

// GeoReady is what a connect takes from the profile.
type GeoReady struct {
	// AssetDir is Xray's asset directory.
	AssetDir string
	// DirectCIDRs are the profile's DirectIp addresses to leave out of the
	// tunnel (/32 each; provider data: never log them), Skipped its other
	// DirectIp entries.
	DirectCIDRs []string
	Skipped     int
	// Summary is the profile's, for the log ("" none).
	Summary string
}

func (g *GeoFiles) logf(format string, args ...any) {
	if g.Logf != nil {
		g.Logf(format, args...)
	}
}

func (g *GeoFiles) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

func (g *GeoFiles) httpClient() *http.Client {
	if g.Client != nil {
		return g.Client
	}
	g.once.Do(func() { g.client = geoClient() })
	return g.client
}

// geoClient downloads direct (no proxy from the environment), redirects only
// to https.
func geoClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSHandshakeTimeout:   ReadTimeout,
			ResponseHeaderTimeout: 30 * time.Second,
			ForceAttemptHTTP2:     true,
		},
		CheckRedirect: httpsRedirectsOnly,
	}
}

func (g *GeoFiles) loadState() string {
	if g.State == nil {
		return ""
	}
	b, err := g.State.Load()
	if err != nil {
		g.logf("VLESS geo files: the saved state is unreadable (%T); starting anew", err)
		return ""
	}
	return string(b)
}

// plan is the stored profile's plan: the files it reads and what to do
// about them, and its DirectIp routes.
func (g *GeoFiles) plan(profile, body, subscriptionURL string) happrouting.ProfileOutput {
	in, _ := json.Marshal(happrouting.ProfileInput{
		Previous: profile, Bodies: []string{body}, SubscriptionURL: subscriptionURL, Dir: g.Dir,
		State: g.loadState(), NowMs: g.now().UnixMilli(), TunCIDR: TunCIDR,
	})
	var out happrouting.ProfileOutput
	if err := json.Unmarshal([]byte(happrouting.ProfileJSON(string(in))), &out); err != nil {
		out.Error = "unreadable answer"
	}
	return out
}

// syncGeo hands the finished downloads over and makes the files Xray loads
// right for the profile (cut or whole); the state is kept.
func (g *GeoFiles) syncGeo(profile, body string, downloaded []string) happrouting.SyncOutput {
	g.mu.Lock()
	defer g.mu.Unlock()
	state := g.loadState()
	in, _ := json.Marshal(happrouting.SyncInput{Dir: g.Dir, Profile: profile, Bodies: []string{body},
		State: state, NowMs: g.now().UnixMilli(), Downloaded: downloaded})
	var out happrouting.SyncOutput
	if err := json.Unmarshal([]byte(happrouting.SyncGeoJSON(string(in))), &out); err != nil {
		out.Error = "unreadable answer"
	}
	if out.Error != "" {
		g.logf("VLESS geo files: sync failed: %s", out.Error)
		return out
	}
	if out.StateChanged && g.State != nil {
		if err := g.State.Save([]byte(out.State)); err != nil {
			g.logf("VLESS geo files: the state was not saved: %T", err)
		}
	}
	for _, f := range slices.Sorted(maps.Keys(out.Downloads)) {
		d := out.Downloads[f]
		g.logf("VLESS geo files: %s handed over: ok=%v (%s)", f, d.OK, d.Detail)
	}
	for _, f := range slices.Sorted(maps.Keys(out.Missing)) {
		g.logf("VLESS geo files: %s lacks %d wanted code(s): %s", f, len(out.Missing[f]), strings.Join(out.Missing[f], ", "))
	}
	for _, n := range out.Notes {
		g.logf("VLESS geo files: %s", n)
	}
	return out
}

// Refresh downloads, in the background, every file the stored profile has
// due (missing, its URL changed, or newer), then hands them over. One run at
// a time: while one runs, its channel is returned. The channel closes when
// the run ends.
func (g *GeoFiles) Refresh(profile, body, subscriptionURL string) <-chan struct{} {
	g.bg.Lock()
	defer g.bg.Unlock()
	if g.running != nil {
		return g.running
	}
	done := make(chan struct{})
	g.running = done
	go func() {
		defer func() {
			g.bg.Lock()
			g.running = nil
			g.bg.Unlock()
			close(done)
		}()
		g.refresh(profile, body, subscriptionURL)
	}()
	return done
}

func (g *GeoFiles) refresh(profile, body, subscriptionURL string) {
	out := g.plan(profile, body, subscriptionURL)
	if out.Error != "" || out.Profile == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), geoDownloadDeadline)
	defer cancel()
	var downloaded []string
	for _, f := range out.Files {
		if f.Plan != happrouting.PlanDownload {
			continue
		}
		started := time.Now()
		n, err := g.download(ctx, f)
		if err != nil {
			g.logf("VLESS geo files: %s (%s) not downloaded: %v", f.File, f.Reason, err)
			continue
		}
		g.logf("VLESS geo files: %s (%s) downloaded, %d bytes in %d ms", f.File, f.Reason, n, time.Since(started).Milliseconds())
		downloaded = append(downloaded, f.File)
	}
	if len(downloaded) > 0 {
		g.syncGeo(out.Profile, body, downloaded)
	}
}

// download fetches f's URL into Dir/<f.Download>, complete or not at all; the
// error names no URL.
func (g *GeoFiles) download(ctx context.Context, f happrouting.FileOutput) (int64, error) {
	if !isHTTPSURL(f.URL) {
		return 0, errors.New("the URL is not an https address")
	}
	if err := os.MkdirAll(g.Dir, 0o700); err != nil {
		return 0, errors.New("the directory cannot be made")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL, nil)
	if err != nil {
		return 0, errors.New("the URL is not usable")
	}
	resp, err := g.httpClient().Do(req)
	if err != nil {
		return 0, errors.New(errClass(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	tmp, err := os.CreateTemp(g.Dir, f.Download+".*.part")
	if err != nil {
		return 0, errors.New("no temporary file")
	}
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, happrouting.MaxBytes+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	switch {
	case err != nil:
		err = errors.New(errClass(err))
	case n > happrouting.MaxBytes:
		err = fmt.Errorf("larger than %d MiB", happrouting.MaxBytes>>20)
	default:
		err = os.Rename(tmp.Name(), filepath.Join(g.Dir, f.Download))
		if err != nil {
			err = errors.New("not moved into place")
		}
	}
	if err != nil {
		os.Remove(tmp.Name())
		return 0, err
	}
	return n, nil
}

// ForConnect is what a connect on body takes from the stored profile: the
// asset directory, after waiting up to wait for missing files a URL can bring
// (the background run goes on past the wait), and the DirectIp routes. Files
// that are only due (newer, URL changed) download in the background for the
// next connect. Without a profile: just the directory.
func (g *GeoFiles) ForConnect(ctx context.Context, profile, body, subscriptionURL string, wait time.Duration) GeoReady {
	ready := GeoReady{AssetDir: g.Dir}
	if profile == "" {
		return ready
	}
	out := g.plan(profile, body, subscriptionURL)
	if out.Error != "" {
		g.logf("VLESS geo files: the profile cannot be planned: %s", out.Error)
		return ready
	}
	if out.Profile == "" {
		return ready
	}
	ready.DirectCIDRs, ready.Skipped, ready.Summary = out.DirectCIDRs, out.DirectCIDRsSkipped, out.Summary
	due := slices.ContainsFunc(out.Files, func(f happrouting.FileOutput) bool { return f.Plan == happrouting.PlanDownload })
	switch {
	case len(out.WaitFor) > 0:
		started := time.Now()
		done := g.Refresh(out.Profile, body, subscriptionURL)
		t := time.NewTimer(wait)
		select {
		case <-done:
			g.logf("VLESS geo files: %s came in %d ms", strings.Join(out.WaitFor, ", "), time.Since(started).Milliseconds())
		case <-t.C:
			g.logf("VLESS geo files: %s not here after %v; going on without", strings.Join(out.WaitFor, ", "), wait)
		case <-ctx.Done():
		}
		t.Stop()
	case due:
		g.Refresh(out.Profile, body, subscriptionURL)
	}
	// Cheap when nothing changed; makes the cut right for this body's codes.
	g.syncGeo(out.Profile, body, nil)
	return ready
}
