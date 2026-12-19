package vless

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// The probe stands in for the WireGuard handshake (Android XrayConnect.probe):
// a VLESS session has none to wait for, so a request from the app through
// the tunnel (TUN → Xray → the server) is the proof that the connect got
// through. Until it answers the tray says "Подключение…".

// ProbeURL is what the probe asks: Google's generate_204.
const ProbeURL = "https://www.gstatic.com/generate_204"

// The probe's course: up to ProbeTimeout in all, an attempt at most
// ProbeAttemptTimeout, ProbeRetry between attempts.
const (
	ProbeTimeout        = 20 * time.Second
	ProbeAttemptTimeout = 5 * time.Second
	ProbeRetry          = 500 * time.Millisecond
)

// ProbeOutcome is what the probe came to.
type ProbeOutcome int

const (
	// ProbeOK: an answer of 200–399 through the tunnel.
	ProbeOK ProbeOutcome = iota
	// ProbeAborted: the connect was cancelled under it.
	ProbeAborted
	// ProbeDown: the tunnel went down under it.
	ProbeDown
	// ProbeFailed: nothing got through in time.
	ProbeFailed
)

// ProbeResult is the outcome, with the status and the time of an answer, or
// the last attempt's problem (a class, safe to log).
type ProbeResult struct {
	Outcome     ProbeOutcome
	Code        int
	After       time.Duration
	LastProblem string
}

// Probe asks url through client until it answers 200–399 or ProbeTimeout
// runs out; stillUp says whether the tunnel is still up. The client should
// follow no redirect (NoRedirects) and go the way the user's traffic goes.
func Probe(ctx context.Context, client *http.Client, url string, stillUp func() bool) ProbeResult {
	return probeLoop(ctx, ProbeTimeout, ProbeRetry, stillUp, time.Now, func(ctx context.Context, timeout time.Duration) (int, error) {
		return probeOnce(ctx, client, url, timeout)
	})
}

// probeLoop is Probe's course, with the request and the clock passed in for
// the test.
func probeLoop(ctx context.Context, timeout, retry time.Duration, stillUp func() bool, now func() time.Time,
	attempt func(ctx context.Context, timeout time.Duration) (int, error)) ProbeResult {
	start := now()
	deadline := start.Add(timeout)
	lastProblem := "no attempt"
	attempts := 0
	for {
		if ctx.Err() != nil {
			return ProbeResult{Outcome: ProbeAborted}
		}
		if stillUp != nil && !stillUp() {
			return ProbeResult{Outcome: ProbeDown}
		}
		left := deadline.Sub(now())
		if left <= 0 {
			break
		}
		attempts++
		code, err := attempt(ctx, min(ProbeAttemptTimeout, left))
		switch {
		case err == nil && code >= 200 && code <= 399:
			return ProbeResult{Outcome: ProbeOK, Code: code, After: now().Sub(start)}
		case err == nil:
			lastProblem = fmt.Sprintf("HTTP %d", code)
		default:
			lastProblem = errClass(err)
		}
		if deadline.Sub(now()) <= 0 {
			break
		}
		t := time.NewTimer(retry)
		select {
		case <-ctx.Done():
			t.Stop()
			return ProbeResult{Outcome: ProbeAborted}
		case <-t.C:
		}
	}
	return ProbeResult{Outcome: ProbeFailed, LastProblem: fmt.Sprintf("%s after %d attempt(s)", lastProblem, attempts)}
}

func probeOnce(ctx context.Context, client *http.Client, url string, timeout time.Duration) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// NoRedirects is a CheckRedirect that hands the redirect back as the answer:
// the probe and the direct check judge the first status.
func NoRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// The direct check (Android DirectCheck, iOS XrayDirectProbe): is the network
// itself whitelist-only? Asked once a VLESS connect got nothing through the
// tunnel and the tunnel is down again: two HTTPS GETs over the physical
// network at the same time — Google's generate_204 (what the probe asks
// through the tunnel; ok only on 204) and api.vk.ru (a VK host the Whitelists
// way itself depends on; ok on any HTTP answer: reaching it is the point).

// DomesticURL is the direct check's domestic host.
const DomesticURL = "https://api.vk.ru/"

// DirectTimeout bounds each request of the direct check.
const DirectTimeout = 5 * time.Second

// Verdict is what the direct check found.
type Verdict int

const (
	// VerdictOffline: neither answered: no network to speak of.
	VerdictOffline Verdict = iota
	// VerdictServer: Google gets through: the VLESS server is the problem.
	VerdictServer
	// VerdictWhitelist: Google does not get through, the domestic host does:
	// only whitelisted sites pass.
	VerdictWhitelist
)

func (v Verdict) String() string {
	switch v {
	case VerdictServer:
		return "server"
	case VerdictWhitelist:
		return "whitelist"
	}
	return "offline"
}

// directOK is the class of an accepted answer.
const directOK = "ok"

// DirectResult is the two answers' classes ("ok", "timeout", "HTTP 302"; no
// address, safe to log) and how long the check took.
type DirectResult struct {
	Google, Domestic string
	Took             time.Duration
}

// Verdict is what the classes say.
func (r DirectResult) Verdict() Verdict { return verdictOf(r.Google, r.Domestic) }

func verdictOf(google, domestic string) Verdict {
	switch {
	case google == directOK:
		return VerdictServer
	case domestic == directOK:
		return VerdictWhitelist
	}
	return VerdictOffline
}

// DirectCheck asks both hosts through client (the physical network, no
// redirects followed), in parallel, each within DirectTimeout.
func DirectCheck(ctx context.Context, client *http.Client) DirectResult {
	started := time.Now()
	var wg sync.WaitGroup
	var google, domestic string
	wg.Add(2)
	go func() {
		defer wg.Done()
		google = directGet(ctx, client, ProbeURL, func(code int) bool { return code == http.StatusNoContent })
	}()
	go func() {
		defer wg.Done()
		domestic = directGet(ctx, client, DomesticURL, func(code int) bool { return code >= 100 && code <= 599 })
	}()
	wg.Wait()
	return DirectResult{Google: google, Domestic: domestic, Took: time.Since(started)}
}

func directGet(ctx context.Context, client *http.Client, url string, accept func(int) bool) string {
	code, err := probeOnce(ctx, client, url, DirectTimeout)
	switch {
	case err == nil && accept(code):
		return directOK
	case err == nil:
		return fmt.Sprintf("HTTP %d", code)
	case errors.Is(err, context.DeadlineExceeded) || isTimeout(err):
		return "timeout"
	}
	return errClass(err)
}

// ServerLabel is how server index (from 0) of the subscription is shown, and
// kept as the tray's choice: the panel's remark without the blanks around
// it, or "Сервер N" (N from 1) for a server without one (Android's
// serverName, wgk_vless_server_unnamed). Never "".
func ServerLabel(remark string, index int) string {
	if s := strings.TrimSpace(remark); s != "" {
		return s
	}
	return fmt.Sprintf("Сервер %d", index+1)
}

// FindServer is the index of the server stored names, and whether the
// subscription has it: the first whose remark is stored — a choice kept
// before labels — else the first whose ServerLabel is. The choice is kept
// by name, not index, because the panel may reorder its list (Android
// VlessRules.pickServer). Not found, or nothing stored: 0, false.
func FindServer(remarks []string, stored string) (int, bool) {
	if stored == "" {
		return 0, false
	}
	for i, r := range remarks {
		if r == stored {
			return i, true
		}
	}
	for i, r := range remarks {
		if ServerLabel(r, i) == stored {
			return i, true
		}
	}
	return 0, false
}

// PickServer is which server of the subscription runs, by index into its
// remarks: the one stored names (FindServer), else, and for a name that is
// gone, the first.
func PickServer(remarks []string, stored string) int {
	i, _ := FindServer(remarks, stored)
	return i
}

// The failures of a connect after Xray started (Android's wgk_vless_failed_*
// strings, word for word).

// NoTrafficMessage: nothing got through the tunnel within ProbeTimeout.
func NoTrafficMessage() string {
	return fmt.Sprintf("Сервер VLESS не ответил за %d с. Попробуйте другой сервер.", int(ProbeTimeout/time.Second))
}

// ServerSilentMessage: nothing got through the tunnel, and the network does
// reach Google directly: the server is the problem.
const ServerSilentMessage = "Сервер не отвечает. Попробуйте другой сервер"

// The outcomes of a server switch in a running session (Android's
// wgk_vless_switch_* strings, word for word).

// SwitchRefusedMessage: the new server did not start; the previous one runs
// again.
func SwitchRefusedMessage(server string) string {
	return server + " не запустился, вернулись на прежний сервер"
}

// SwitchNoAnswerMessage: the new server did not answer the probe; the
// previous one runs again.
func SwitchNoAnswerMessage(server string) string {
	return fmt.Sprintf("%s не ответил за %d с, вернулись на прежний сервер", server, int(ProbeTimeout/time.Second))
}

// SwitchDownMessage: neither server runs; the VPN went down.
const SwitchDownMessage = "Сервер не запустился, VPN отключён"

// SwitchWaitMessage: a connect or another switch is under way.
const SwitchWaitMessage = "Дождитесь подключения"
