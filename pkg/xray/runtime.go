/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

// Package xray runs Xray-core (VLESS and the rest of xraydistro) inside the
// app's process: the Windows port of the iOS pkg/xray (wgkeybot-ios e2e1886,
// a85d54f), itself a port of Android's xray_runtime.go (tunnel/tools/libwg-go,
// 2026-12-11).
//
// Xray-core is linked into the exe rather than run as an xray.exe of its own,
// as on Android and iOS: one process, one Go runtime, one log. The config
// comes from xrayconf.Prepare. Its one inbound is either Xray's tun inbound,
// which on Windows opens the Wintun adapter by name and sets it up itself
// (addresses, DNS, routes, WFP filters: proxy/tun/tun_windows.go), or, in the
// SOCKS mode, a SOCKS5 listener on loopback.
//
// Differences from iOS, each for a reason of the platform:
//   - No descriptor: there is none to hand over on Windows; the tun inbound
//     opens the adapter itself (winbridge creates and keeps it).
//   - Sockets: Xray's own outgoing sockets are bound to the physical
//     interface by its tun inbound (autoSystemRoutingTable implies
//     autoOutboundsInterface "auto": IP_UNICAST_IF, and weak host send off on
//     that interface); dialerControl only refuses them while no instance
//     runs. The runtime's own resolver sockets (DoH, the network's DNS) are
//     bound here, to the interface SetNetwork names (IP_UNICAST_IF).
//   - No memory regime (iOS memory.go, burst.go, the HTTP/2 GOROOT patch, the
//     XHTTP upload cap) and no Debug route diagnostics: they exist for the
//     iOS extension's 50 MB cap.
//
// Kept from iOS: the server's names over DoH (xrayserver), closing Xray's
// sockets when the physical network changes (network.go, conn_reset.go) and
// after a long sleep (freeze.go), and scrubbing hosts out of Xray's log lines
// (log_scrub.go): the log goes to support.
//
// Nothing here runs before the first Start: the hooks are installed by it, so
// the WireGuard/TURN paths and the host tests meet none of this unless they
// start Xray.
package xray

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	xlog "github.com/xtls/xray-core/app/log"
	clog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport/internet"

	"github.com/wgkeybot/windows/pkg/xrayconf"
	_ "github.com/wgkeybot/windows/pkg/xraydistro"
	"github.com/wgkeybot/windows/pkg/xrayserver"
)

// Start's return codes (Android TurnBackend.XRAY_*).
const (
	StartOK             = 0
	StartConfigRejected = -1
	StartAlreadyRunning = -2
	StartFailed         = -3
)

var (
	// mu serialises start and stop; at most one instance exists.
	mu   sync.Mutex
	inst *core.Instance

	// active is true from just before core.New until the instance is closed:
	// the window in which Xray's sockets are let out. Outside it the dialer
	// controller refuses every socket (dialerControl).
	active atomic.Bool

	// redact masks the running config's secrets in every line Xray logs and
	// in last_error. Replaced at each start, before core.New.
	redact atomic.Pointer[xrayconf.Redactor]

	hooksOnce sync.Once
)

// status is what Status reports, under its own lock so that a poll once a
// second never waits behind a start or a stop holding mu.
var status struct {
	sync.Mutex
	since     time.Time
	up, down  stats.Counter
	lastError string
}

// ── logging ──────────────────────────────────────────────────────────────────

// Logger takes one finished line of the journal. The bridge passes the
// tunnel journal's writer (proxy.LogLine): the same file, rotation, time
// stamps and mirror masking as the TURN path's lines.
type Logger func(line string)

var logger atomic.Pointer[Logger]

// SetLogger sets where the runtime's and Xray's lines go; nil sends them to
// stderr. Safe to call at any time.
func SetLogger(l Logger) {
	if l == nil {
		logger.Store(nil)
		return
	}
	logger.Store(&l)
}

// write sends one line with the [XRAY] prefix through the Redactor.
func write(line string) {
	deliver("[XRAY] " + scrubLine(redact.Load().Redact(line)))
}

// deliver hands a finished line to the sink. Only write and writeDialLine
// call it.
func deliver(line string) {
	if l := logger.Load(); l != nil {
		(*l)(line)
		return
	}
	_, _ = fmt.Fprintln(os.Stderr, line)
}

func logInfo(format string, args ...any) {
	write(fmt.Sprintf(format, args...))
}

func logError(format string, args ...any) {
	write("[Error] " + fmt.Sprintf(format, args...))
}

// logHandler is Xray's log handler: its console and file handlers are
// replaced with this one (installHooks), so its error log reaches the journal
// and nothing of it reaches a file of its own or stdout.
type logHandler struct{}

func (logHandler) Handle(msg clog.Message) {
	g, ok := msg.(*clog.GeneralMessage)
	if !ok {
		// Access and DNS logs name the sites the user opens. The config turns
		// both off (xrayconf.EnforceLog); this is the second lock on the same
		// door.
		return
	}
	// GeneralMessage.String() carries the severity: "[Warning] …". Scrubbed
	// (log_scrub.go) before anything else sees it, so identical lines are
	// told apart by what is left, and last_error carries no host either.
	line := scrubLine(redact.Load().Redact(g.String()))
	if out := xrayRepeats.pass(line); out != "" {
		write(out)
	}
	if g.Severity == clog.Severity_Error && active.Load() {
		// The latest error of the running instance is the best answer to "why
		// does nothing load" that the status can give: Xray goes on running
		// through a dead server, it only says so here.
		setLastError(line)
	}
}

// setLastError keeps a redacted, scrubbed, bounded copy for Status.
func setLastError(s string) {
	s = scrubLine(redact.Load().Redact(s))
	if len(s) > 512 {
		s = s[:512] + "…"
	}
	status.Lock()
	status.lastError = s
	status.Unlock()
}

// installHooks registers the log handler, the socket controller and the
// system dialer, once per process. They stay registered for good (Xray has no
// call to remove one): the controller refuses every socket while no instance
// runs, and nothing but Xray reaches any of them.
func installHooks() {
	hooksOnce.Do(func() {
		creator := func(xlog.LogType, xlog.HandlerCreatorOptions) (clog.Handler, error) {
			return logHandler{}, nil
		}
		_ = xlog.RegisterHandlerCreator(xlog.LogType_Console, creator)
		// A log file would be a second journal the redaction does not cover;
		// EnforceLog drops the paths, and this sends a path that got through
		// to the journal as well.
		_ = xlog.RegisterHandlerCreator(xlog.LogType_File, creator)
		// Controller first: RegisterDialerController refuses (though it still
		// appends) once the system dialer is not Xray's default one. The tun
		// inbound appends its own (the binding to the physical interface) at
		// every start, past this refusal: the default dialer below runs them
		// all.
		_ = internet.RegisterDialerController(dialerControl)
		// resettingDialer, innermost: the sockets SetNetwork closes when the
		// network changes (conn_reset.go). A dial it refuses after a change
		// counts as a failed one.
		internet.UseAlternativeSystemDialer(systemDialer{inner: resettingDialer{inner: &internet.DefaultSystemDialer{}}})
	})
}

// ── start, stop, status ──────────────────────────────────────────────────────

// StartOptions are Start's settings, the app's own.
type StartOptions struct {
	// AssetDir holds geoip.dat / geosite.dat (%APPDATA%\WgKeyBot\xray).
	AssetDir string
	// LogLevel is Xray's error-log level; empty: the config's own.
	LogLevel string
	// ServerDNS is how the server's names are resolved: "doh" (the default,
	// also when empty) or "system", the network's DNS alone.
	ServerDNS string
	// SystemDNS are the physical network's resolvers, read before the tunnel
	// is up (winbridge.GetSystemDNS): addresses, with or without a port. See
	// extension_dns.go.
	SystemDNS []string
	// BindPhysical: the runtime's own resolver sockets must be bound to the
	// physical interface SetNetwork named, and are refused while it names
	// none. The VPN mode, where the routes send everything else into the
	// TUN; without it (the SOCKS mode) they take the system's routes.
	BindPhysical bool
}

func fail(code int, format string, args ...any) int {
	msg := redact.Load().Redact(fmt.Sprintf(format, args...))
	logError("not started (%d): %s", code, msg)
	setLastError(msg)
	return code
}

// runConfig is the config Start runs: the log rules enforced (EnforceLog),
// whatever the caller passed.
func runConfig(config string, opts StartOptions) ([]byte, error) {
	return xrayconf.EnforceLog([]byte(config), opts.LogLevel)
}

// Start runs Xray with a config from Prepare: on the Wintun adapter its tun
// inbound names, or behind its SOCKS listener.
func Start(config string, opts StartOptions) (code int) {
	mu.Lock()
	defer mu.Unlock()
	if inst != nil {
		logInfo("start refused: an instance is running already")
		return StartAlreadyRunning
	}

	redact.Store(xrayconf.NewRedactor([]byte(config)))
	installHooks()
	status.Lock()
	status.lastError = ""
	status.Unlock()

	cfg, err := runConfig(config, opts)
	if err != nil {
		return fail(StartConfigRejected, "%v", err)
	}
	sum, err := xrayconf.Summarize(cfg)
	if err != nil {
		return fail(StartConfigRejected, "%v", err)
	}
	if sum.LocalTag == "" {
		// Without the inbound Prepare put in place Xray would listen on
		// whatever ports the config names: not a config from Prepare.
		return fail(StartConfigRejected, "config has no tun or socks inbound")
	}

	setSystemDNS(opts.SystemDNS)
	requireBind.Store(opts.BindPhysical)

	// The server's names go to DoH (servers); resolution starts now, before
	// Xray dials, so the first connection does not wait for it.
	hosts := xrayserver.Hosts(cfg)
	mode := xrayserver.ParseMode(opts.ServerDNS)
	serverModeV.Store(int32(mode))
	servers.Reset(hosts, mode)
	for _, h := range hosts {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*dohTimeout)
			defer cancel()
			if ips, source, fresh, err := servers.Resolve(ctx, h); err == nil && fresh {
				logInfo("server address: %d from %s (server names via %s)", len(ips), source, mode.String())
			}
		}()
	}
	logInfo("server names: %d, resolved via %s", len(hosts), mode.String())

	if opts.AssetDir != "" {
		if err := os.MkdirAll(opts.AssetDir, 0o700); err != nil {
			return fail(StartFailed, "asset directory: %v", err)
		}
		// Read at config build time (geoip:/geosite: rules) and later by the
		// geodata app, so it is set before either.
		_ = os.Setenv(platform.AssetLocation, opts.AssetDir)
	}

	active.Store(true)
	var started *core.Instance
	defer func() {
		// A panic inside Xray would take the whole app down with it.
		if r := recover(); r != nil {
			if started != nil {
				_ = started.Close()
			}
			active.Store(false)
			code = fail(StartFailed, "panic: %v", r)
		}
	}()

	pb, err := serial.LoadJSONConfig(bytes.NewReader(cfg))
	if err != nil {
		active.Store(false)
		return fail(StartConfigRejected, "%v", err)
	}
	started, err = core.New(pb)
	if err != nil {
		started = nil
		active.Store(false)
		return fail(StartConfigRejected, "%v", err)
	}
	if err := started.Start(); err != nil {
		// The adapter that would not open, a port the SOCKS listener could
		// not take, WFP filters Windows refused: all at Start.
		_ = started.Close()
		started = nil
		active.Store(false)
		return fail(StartFailed, "%v", err)
	}

	var up, down stats.Counter
	if sm, ok := started.GetFeature(stats.ManagerType()).(stats.Manager); ok {
		up = sm.GetCounter("inbound>>>" + sum.LocalTag + ">>>traffic>>>uplink")
		down = sm.GetCounter("inbound>>>" + sum.LocalTag + ">>>traffic>>>downlink")
	}
	if up == nil || down == nil {
		logInfo("traffic counters unavailable: the config has no stats section or policy")
	}
	inst = started
	// Only once the instance runs: a Start that fails before this point
	// leaves no detector behind.
	startFreezeDetector()
	status.Lock()
	status.since = time.Now()
	status.up, status.down = up, down
	status.Unlock()
	logInfo("started: Xray %s, %d outbound(s), %s inbound %q, %d secret(s) masked in this log",
		core.Version(), sum.Outbounds, sum.LocalProtocol, sum.LocalTag, redact.Load().Count())
	return StartOK
}

// Stop stops the instance, if any: it returns once the instance is closed —
// with the tun inbound, the adapter's addresses, routes, DNS and WFP filters
// taken off (proxy/tun/tun_windows.go Close) — and the sockets it left open.
func Stop() {
	mu.Lock()
	defer mu.Unlock()
	if inst == nil {
		return
	}
	status.Lock()
	since, up, down := status.since, counterValue(status.up), counterValue(status.down)
	status.Unlock()

	err := inst.Close()
	inst = nil
	active.Store(false)
	servers.Reset(nil, serverMode())
	stopFreezeDetector()
	// Closing the instance does not close every socket it dialed: XHTTP keeps
	// its HTTP/2 and QUIC connections in a process-wide map that is never
	// emptied (splithttp's globalDialerMap), so after a server switch the
	// stopped server's would stay open beside the new one's until they idle
	// out, 300 s (iOS 27d7d83). The sweep of a network change closes them now;
	// a dial still in flight is refused when it completes.
	network.Lock()
	sweep := nextGenLocked()
	network.Unlock()
	closed := closeStale(sweep)

	status.Lock()
	status.since = time.Time{}
	status.up, status.down = nil, nil
	status.Unlock()
	if err != nil {
		logError("stopped after %s with a close error: %v; closed %d connection(s) left open", time.Since(since).Round(time.Second), err, closed)
	} else {
		logInfo("stopped after %s: up %d B, down %d B; closed %d connection(s) left open", time.Since(since).Round(time.Second), up, down, closed)
	}
}

func counterValue(c stats.Counter) int64 {
	if c == nil {
		return 0
	}
	return c.Value()
}

// Info is the instance's state (Android wgXrayStatus, iOS tnlXrayStatus).
type Info struct {
	Running bool
	// Since: when the running instance started; zero when none runs.
	Since time.Time
	// Up, Down: bytes that passed the local inbound, the server's and direct
	// traffic together.
	Up, Down int64
	// LastError: the latest error line of the running instance (redacted,
	// scrubbed), or why the last start failed.
	LastError string
	Version   string
}

// Status is the instance's state.
func Status() Info {
	status.Lock()
	defer status.Unlock()
	return Info{
		Running:   !status.since.IsZero(),
		Since:     status.since,
		Up:        counterValue(status.up),
		Down:      counterValue(status.down),
		LastError: status.lastError,
		Version:   core.Version(),
	}
}

// Running says whether an instance runs. It does not wait for a Start or a
// Stop under way (they hold mu while the adapter opens or closes): it reads
// the status, which a Start marks once the instance runs and a Stop clears.
func Running() bool {
	status.Lock()
	defer status.Unlock()
	return !status.since.IsZero()
}
