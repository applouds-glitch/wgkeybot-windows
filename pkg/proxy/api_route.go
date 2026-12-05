/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/wgkeybot/windows/pkg/dnstun"
)

// The ways to our API for the app's own requests to it: the config import and
// refresh (winbridge/config.go).
//
// The API has a second address, the mirror: the same server behind Yandex
// Cloud CDN (the bot's TURN-DEPLOY.md, in service since 2026-12-05), whose
// edges a whitelist that drops the API's own address may let through. Its
// host name is kept masked with the built-in DNS tunnel (dnstun.BuiltinMirror),
// so that neither the source nor strings(1) of the program names it, and the
// log lines say "<mirror>" (dnstun.RedactMirror, in logf and on the mirror's
// errors). It is asked as any https origin: its own host in the URL, hence in
// the Host header and the TLS name. A request goes to the API's address, then
// to the mirror, and only then through the DNS tunnel (dnstun_side.go). Only
// no answer at all moves on: an answer from either address (401, 426, 404, any
// status) is the server's word, the other would say the same.
//
// When the API's own address gets no answer over the physical network, the
// app remembers it (apiRouteFileName, in the app's folder) and puts the mirror
// first for apiMirrorFirstFor: a whitelist that drops the address once drops it
// on the next request too, and each such request would wait apiDirectTimeout
// for nothing first (the user's call, 2026-12-05). The mark lapses on its own,
// after which the API's address is asked first again once; an answer from it,
// whatever it says, lifts the mark at once.
//
// Never the DNS tunnel while our own tunnel is up or being raised (the user's
// rule, Android f6d0b5a0, 2026-12-03): a direct request that fails then says
// that our tunnel carries nothing, not that a whitelist stands in the way, and
// the DNS tunnel would send its queries past it.
//
// Port of Android ApiClient.request and ApiRoute.kt (816ad45a, 1dbd79dc,
// f6d0b5a0, 96161dda), by way of iOS api_route.go and ConfigImporter.request.
// Windows:
//
//   - The whole walk is here, not in the app: winbridge builds for Windows
//     alone, and the order of the ways, the mark and the tunnel rule have to be
//     tested on the host. winbridge gives the transports and its tunnel's
//     state (APIClient).
//   - Our tunnel in SOCKS mode leaves the system's traffic alone. With it up a
//     request goes through its netstack first (APIOurTunnel.Through), then
//     directly over the physical network, and that direct request sets and
//     lifts the mark (as the credential fetch in the iOS extension does). In
//     VPN mode a direct request goes into wintun and says nothing of the
//     physical network, as on Android with the tunnel up.
//   - Our server's credentials (server_creds.go) take the same chain, with our
//     tunnel up counted from its WireGuard (getServerCreds): through it first,
//     then over the physical network — in VPN mode past the tunnel, each
//     address on a socket bound to the physical interface, no route left
//     behind (APIOurTunnel.Outside) — and never the DNS
//     tunnel; down, as the app's requests.
//   - No debug override (Android's api= in ab.txt).
//   - The folder of the mark and the tickets is the app's (APIClient.Dir,
//     %APPDATA%\WgKeyBot).

const (
	apiRouteFileName    = "api_route.json"
	apiRouteFileVersion = 1

	// dnstunTicketFileName keeps the DNS tunnel's TLS session tickets, so that
	// the first request after a restart resumes (369 bytes down instead of
	// 3775, iOS).
	dnstunTicketFileName = "dnstun_tls.json"
)

// apiMirrorFirstFor is how long one failure of the API's own address puts the
// mirror first. A day: a machine that left the whitelisted network pays one
// more direct wait a day, not one per request.
var apiMirrorFirstFor = 24 * time.Hour

// The bounds of one way; vars, tests shrink them.
var (
	// apiDirectTimeout bounds each direct request, name lookup, connect, TLS
	// and answer together (Android 1dbd79dc, then 96161dda). A whitelist does
	// not refuse, it drops the SYN or the TLS reply, so this wait is what stands
	// between the user and the next way; the API connects in about 0.4 s and
	// answers in under a second (2026-12-03).
	apiDirectTimeout = 3 * time.Second
	// apiThroughOursTimeout bounds a request through our own tunnel: TCP and
	// TLS over the relays, half a second on the owner's iPhone (2026-12-04).
	apiThroughOursTimeout = 10 * time.Second
	// apiTunnelTimeout bounds the DNS tunnel, session and request: a session
	// came up in 2-5 s on 2026-12-03 and the import's request took about a
	// second more; 45 s leaves room for a slow resolver pool without holding a
	// refresh for minutes.
	apiTunnelTimeout = 45 * time.Second
)

// apiWay is one way to the API over the network the process is on.
type apiWay int

const (
	apiWayPrimary apiWay = iota
	apiWayMirror
)

func (w apiWay) String() string {
	if w == apiWayMirror {
		return "mirror"
	}
	return "direct"
}

// apiMirrorBase is the mirror's https origin, "" without one.
func apiMirrorBase() string {
	host, err := dnstun.BuiltinMirror()
	if err != nil {
		return ""
	}
	return "https://" + host
}

// apiDirectWays is the order to ask the API in directly: the API's address,
// then the mirror, or the mirror first while it is marked.
func apiDirectWays(mirrorFirst bool) []apiWay {
	if mirrorFirst {
		return []apiWay{apiWayMirror, apiWayPrimary}
	}
	return []apiWay{apiWayPrimary, apiWayMirror}
}

type apiRouteFile struct {
	Version         int   `json:"v"`
	PrimaryFailedMs int64 `json:"primary_failed_ms"` // Unix milliseconds
}

func apiRoutePath(dir string) string {
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, apiRouteFileName)
}

// apiMirrorFirst says whether the mirror goes first at now: the API's own
// address got no answer less than apiMirrorFirstFor ago. A mark from the
// future (the clock was moved back) does not count. Missing or unreadable, the
// file puts nothing first.
func apiMirrorFirst(dir string, now time.Time) bool {
	path := apiRoutePath(dir)
	if path == "" {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var f apiRouteFile
	if json.Unmarshal(data, &f) != nil || f.Version != apiRouteFileVersion || f.PrimaryFailedMs <= 0 {
		return false
	}
	age := now.Sub(time.UnixMilli(f.PrimaryFailedMs))
	return age >= 0 && age < apiMirrorFirstFor
}

// apiRouteWrite keeps the writers of the file apart: an import and a refresh
// can fail together, and replaceFile's one temp name let the second rename
// find nothing (seen on the Pixel, 2026-12-05).
var apiRouteWrite sync.Mutex

// apiNotePrimary records what the API's own address did over the physical
// network: no answer marks the mirror first from now, an answer lifts the mark.
func apiNotePrimary(dir string, answered bool, now time.Time) {
	lifted, err := apiWriteMark(dir, answered, now)
	switch {
	case err != nil:
		turnLog("[API] mirror-first mark not saved: %v", err)
	case lifted:
		turnLog("[API] the API's own address answered: no longer the mirror first")
	}
}

// apiWriteMark writes the mark (answered false) or removes it, lifted saying
// that there was one to remove. Nothing without a folder.
func apiWriteMark(dir string, answered bool, now time.Time) (lifted bool, err error) {
	path := apiRoutePath(dir)
	if path == "" {
		return false, nil
	}
	apiRouteWrite.Lock()
	defer apiRouteWrite.Unlock()
	if answered {
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return err == nil, err
	}
	data, _ := json.Marshal(apiRouteFile{Version: apiRouteFileVersion, PrimaryFailedMs: now.UnixMilli()})
	return false, replaceFile(path, data)
}

// apiUsableResolvers is the network's DNS servers as the DNS tunnel takes them
// (Android DnsTunnelFallback.usableResolvers): a link-local address needs its
// interface, which the tunnel's sockets do not bind to, and a loopback or
// unspecified one is no server of the network's; a zone goes, and each server
// comes once.
func apiUsableResolvers(servers []string) []string {
	var out []string
	seen := map[netip.Addr]bool{}
	for _, s := range servers {
		s = strings.TrimSpace(s)
		if i := strings.IndexByte(s, '%'); i >= 0 {
			s = s[:i]
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		a = a.Unmap()
		if a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, a.String())
	}
	return out
}

// APIGetFunc is one way's GET of target with headers: the status and the body
// of an answer, or an error for a request that got no answer at all. Its
// errors must not carry the URL: the init path carries the user's token.
type APIGetFunc func(ctx context.Context, target string, headers map[string]string) (status int, body []byte, err error)

// APIOurTunnel is our own tunnel as the app sees it at one moment.
type APIOurTunnel struct {
	// Up: up, being raised, reconnected or taken down. No DNS tunnel then.
	Up bool
	// Physical: a direct request leaves over the physical network — always
	// with our tunnel down, and in SOCKS mode, which leaves the system's
	// traffic alone; not in VPN mode, whose routes take it into the tunnel. Only
	// such a request says what a whitelist lets through (the mark).
	Physical bool
	// Through asks through our tunnel itself where a direct request would not
	// go into it (SOCKS mode's netstack); nil without one.
	Through APIGetFunc
	// Outside asks over the physical network, past our tunnel, where a direct
	// request would go into it (VPN mode: each address dialled on a socket bound
	// to the physical interface, DialIPOutsideTunnel, no route left behind);
	// nil where a direct request leaves over the
	// physical network anyway. Only the credential fetch of our server's takes
	// it (getServerCreds): the app's own requests with our tunnel up go through
	// the tunnel alone, as Android's do.
	Outside APIGetFunc
}

// APIClient walks the ways to our API for one GET.
type APIClient struct {
	// Primary is the API's own origin, "https://host".
	Primary string
	// Dir holds the mark and the DNS tunnel's tickets; "" keeps neither.
	Dir string
	// Direct asks over the network the process's sockets take.
	Direct APIGetFunc
	// OurTunnel says what our tunnel is doing; nil: it is down.
	OurTunnel func() APIOurTunnel
	// Resolvers lists the physical network's DNS servers, which the DNS tunnel
	// asks before the built-in ones; called only when the tunnel is tried.
	Resolvers func() []string

	// dnsTunnel stands in for dnstunGet in tests.
	dnsTunnel func(ctx context.Context, cfg dnstun.Config, target string, headers map[string]string) (dnstun.Response, error)
}

// APIAnswer is what the API said, by whichever way.
type APIAnswer struct {
	Status int
	Body   []byte
	// Way names the way that answered: "direct", "mirror", "our tunnel" or
	// "DNS tunnel over udp"/"tcp".
	Way string
}

// APIUnreachableError: no way got an answer from the API. Err is the first
// way's failure — the one whose kind the user is told — without the URL and
// without the mirror's host name; the others are in the log.
type APIUnreachableError struct{ Err error }

func (e *APIUnreachableError) Error() string { return e.Err.Error() }
func (e *APIUnreachableError) Unwrap() error { return e.Err }

// ErrAPINoAnswer: a way got no answer within its bound.
var ErrAPINoAnswer = errors.New("no answer")

func (c *APIClient) ourTunnel() APIOurTunnel {
	if c.OurTunnel == nil {
		return APIOurTunnel{Physical: true}
	}
	return c.OurTunnel()
}

// apiLogPath is path for the log: the init token stays out of it.
func apiLogPath(path string) string {
	if strings.HasPrefix(path, "/api/v1/init/") {
		return "/api/v1/init/…"
	}
	return path
}

// ask is one way's request within timeout. Its own deadline passing becomes
// ErrAPINoAnswer; ctx's own end is the caller's to see.
func ask(ctx context.Context, get APIGetFunc, timeout time.Duration, target string, headers map[string]string) (int, []byte, error) {
	wayCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	status, body, err := get(wayCtx, target, headers)
	if err != nil && ctx.Err() == nil && wayCtx.Err() != nil {
		err = fmt.Errorf("%w in %s", ErrAPINoAnswer, timeout)
	}
	return status, body, err
}

// Get asks the API for path with headers: through our tunnel first when it is
// up in SOCKS mode, then the API's address and the mirror in apiDirectWays'
// order, then — with our tunnel down — the DNS tunnel. The first answer is
// returned whatever its status; with none, an *APIUnreachableError. A ctx that
// ends returns its own error and leaves no mark: it says nothing about the
// network.
func (c *APIClient) Get(ctx context.Context, path string, headers map[string]string) (APIAnswer, error) {
	return c.walk(ctx, path, headers, c.appPlan())
}

// getServerCreds is Get for our server's credentials (server_creds.go). Our
// tunnel counts as up once its WireGuard is (ourTunnelAttached), not while the
// tray raises it: a start's fetch comes before WireGuard, its direct requests
// leave over the physical network, and the DNS tunnel may follow them. With it
// up — a renewal ahead of the end, a rotation after a relay refused the
// credential, a transport rebuilt under the live tunnel — the request goes
// through the tunnel first (SOCKS mode: its netstack; VPN mode: a plain dial,
// into wintun), then over the physical network (SOCKS mode: a plain dial; VPN
// mode: past the tunnel, Outside), and never through the DNS tunnel (Android
// f6542aab): the relays that carry the tunnel reach our API under a whitelist
// too.
func (c *APIClient) getServerCreds(ctx context.Context, path string, headers map[string]string) (APIAnswer, error) {
	return c.walk(ctx, path, headers, c.credsPlan())
}

// apiPlan is the ways of one request and the rule of our tunnel it follows.
type apiPlan struct {
	// through asks through our tunnel, at the API's own address; nil: not
	// tried.
	through APIGetFunc
	// direct asks the API's address and its mirror; nil: neither.
	direct APIGetFunc
	// pastTunnel: direct goes past our tunnel (APIOurTunnel.Outside), and the
	// log says so.
	pastTunnel bool
	// physical: direct leaves over the physical network, so its answer, or
	// none, says what a whitelist lets through (the mark). stillPhysical asks
	// again after a failure: a connect may have taken our tunnel up meanwhile.
	physical      bool
	stillPhysical func() bool
	// up reports whether our tunnel is up now: then no DNS tunnel.
	up func() bool
}

// appPlan is the rule of the app's own requests (the config): our tunnel up,
// being raised, reconnected or taken down (APIOurTunnel.Up) keeps the DNS
// tunnel away; through it first only in SOCKS mode, whose direct requests
// leave over the physical network.
func (c *APIClient) appPlan() apiPlan {
	ours := c.ourTunnel()
	p := apiPlan{
		direct:        c.Direct,
		physical:      ours.Physical,
		stillPhysical: func() bool { return c.ourTunnel().Physical },
		up:            func() bool { return c.ourTunnel().Up },
	}
	if ours.Up {
		p.through = ours.Through
	}
	return p
}

// credsPlan is the rule of our server's credentials (getServerCreds).
func (c *APIClient) credsPlan() apiPlan {
	p := apiPlan{direct: c.Direct, up: ourTunnelAttached}
	if !ourTunnelAttached() {
		// Nothing of ours is routed: a direct request leaves over the physical
		// network in either mode.
		p.physical = true
		p.stillPhysical = func() bool { return !ourTunnelAttached() }
		return p
	}
	ours := c.ourTunnel()
	switch {
	case ours.Physical:
		// SOCKS mode: through its netstack, then directly.
		p.through = ours.Through
		p.physical = true
		p.stillPhysical = func() bool { return c.ourTunnel().Physical }
	case ours.Outside != nil:
		// VPN mode: a plain dial goes into wintun — through our tunnel — and
		// past it each address goes on a socket bound to the physical
		// interface (DialIPOutsideTunnel).
		p.through = c.Direct
		p.direct, p.pastTunnel = ours.Outside, true
		p.physical = true
		p.stillPhysical = func() bool { return true }
	default:
		// VPN mode with no way past the tunnel: through it, at either address.
		p.stillPhysical = func() bool { return false }
	}
	return p
}

// walk asks the API for path by p's ways: through our tunnel, the API's
// address and the mirror, then — our tunnel down — the DNS tunnel.
func (c *APIClient) walk(ctx context.Context, path string, headers map[string]string, p apiPlan) (APIAnswer, error) {
	logPath := apiLogPath(path)
	started := time.Now()
	elapsed := func() string { return time.Since(started).Round(100 * time.Millisecond).String() }
	primary := c.Primary + path

	var first error
	var tried []string
	failed := func(way string, err error) {
		tried = append(tried, fmt.Sprintf("%s failed after %s (%v)", way, elapsed(), err))
		if first == nil {
			first = err
		}
	}

	if p.through != nil {
		status, body, err := ask(ctx, p.through, apiThroughOursTimeout, primary, headers)
		if ctx.Err() != nil {
			return APIAnswer{}, ctx.Err()
		}
		if err == nil {
			turnLog("[API] GET %s: through our tunnel HTTP %d in %s", logPath, status, elapsed())
			return APIAnswer{Status: status, Body: body, Way: "our tunnel"}, nil
		}
		failed("our tunnel", err)
	}

	for _, way := range apiDirectWays(apiMirrorFirst(c.Dir, time.Now())) {
		if p.direct == nil {
			break
		}
		target := primary
		if way == apiWayMirror {
			base := apiMirrorBase()
			if base == "" {
				continue // no mirror built in
			}
			target = base + path
		}
		name := way.String()
		if p.pastTunnel {
			name += " past our tunnel"
		}
		status, body, err := ask(ctx, p.direct, apiDirectTimeout, target, headers)
		if err != nil && way == apiWayMirror {
			// The user reads it, and the log keeps it.
			err = errors.New(dnstun.RedactMirror(err.Error()))
		}
		if ctx.Err() != nil {
			return APIAnswer{}, ctx.Err()
		}
		// Only the physical network says what a whitelist lets through; asked
		// again after a failure, since a connect may have taken our tunnel up
		// in VPN mode during the wait.
		if way == apiWayPrimary && p.physical && (err == nil || p.stillPhysical()) {
			apiNotePrimary(c.Dir, err == nil, time.Now())
		}
		if err == nil {
			turnLog("[API] GET %s: %s HTTP %d in %s", logPath, name, status, elapsed())
			return APIAnswer{Status: status, Body: body, Way: name}, nil
		}
		failed(name, err)
	}

	if first == nil { // the API's own address is always asked; kept safe all the same
		first = errors.New("no way to the API was tried")
	}
	why := strings.Join(tried, "; ")
	// Asked again, not reused: a connect may have taken our tunnel up during
	// the direct requests' wait.
	if p.up() {
		turnLog("[API] GET %s: %s — our tunnel is up or rising: not trying the DNS tunnel", logPath, why)
		return APIAnswer{}, &APIUnreachableError{Err: first}
	}
	turnLog("[API] GET %s: %s — through the DNS tunnel", logPath, why)
	status, body, transport, err := c.askDNSTunnel(ctx, primary, headers)
	if ctx.Err() != nil {
		return APIAnswer{}, ctx.Err()
	}
	if err != nil {
		turnLog("[API] GET %s: DNS tunnel failed after %s (%v)", logPath, elapsed(), err)
		return APIAnswer{}, &APIUnreachableError{Err: first}
	}
	turnLog("[API] GET %s: DNS tunnel HTTP %d in %s", logPath, status, elapsed())
	return APIAnswer{Status: status, Body: body, Way: "DNS tunnel over " + transport}, nil
}

// askDNSTunnel GETs target through the built-in DNS tunnel, the physical
// network's own resolvers first. It asks the API's own address: the tunnel's
// exit reaches it.
func (c *APIClient) askDNSTunnel(ctx context.Context, target string, headers map[string]string) (int, []byte, string, error) {
	var resolvers []string
	if c.Resolvers != nil {
		resolvers = apiUsableResolvers(c.Resolvers())
	}
	cfg := dnstun.Config{Resolvers: resolvers}
	if c.Dir != "" {
		cfg.TicketFile = filepath.Join(c.Dir, dnstunTicketFileName)
	}
	cfg, err := dnstun.WithBuiltin(cfg)
	if err != nil {
		return 0, nil, "", err
	}
	get := c.dnsTunnel
	if get == nil {
		get = dnstunGet
	}
	ctx, cancel := context.WithTimeout(ctx, apiTunnelTimeout)
	defer cancel()
	resp, err := get(ctx, cfg, target, headers)
	if err != nil {
		return 0, nil, "", err
	}
	return resp.Status, resp.Body, resp.Transport, nil
}
