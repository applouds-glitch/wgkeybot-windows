/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/wgkeybot/windows/pkg/dnstun"
	dnstunlogger "github.com/wgkeybot/windows/pkg/dnstun/logger"
)

// The DNS-tunnel side channel (pkg/dnstun, MasterDnsVPN's client). It is for the
// few small requests to our own API that a whitelist would otherwise stop: the
// config import and refresh (api_route.go). On 2026-11-11 the RTK whitelist
// reset TLS to the config API, while on 2026-12-03 the operator's own resolvers
// still reached foreign authoritative servers; a tunnel through them is what is
// left. It is no data path: a session takes tens of seconds and carries
// kilobytes.
//
// Port of Android dnstun_side.go (71e5696a, d25e7abe, 816ad45a) by way of iOS
// pkg/proxy/dnstun_side.go. Windows:
//
//   - DNSTunnelGet/DNSTunnelClose keep the bridge's JSON shape of the other
//     ports; the app's own chain (APIClient) calls dnstunGet directly, in
//     process.
//   - No protect: the tunnel is asked only while our tunnel is down and not
//     being raised (the user's rule, Android f6d0b5a0), and then the process's
//     sockets leave over the physical network anyway: no routes of ours are in
//     place. dnstunclient.SocketControl (dns_transport.go, the reserve mode's)
//     asks the bypass router, and with no router set it does nothing.
//   - The journal is the proxy's (wgkeybot.log with --debug).

func init() {
	dnstunlogger.ConsoleWriter = dnstunLogWriter{}
}

// dnstunLogWriter puts the client's log lines into the process's journal: "2026/12/03
// 02:42:59 [MasterDnsVPN Client] [INFO] text" becomes "[DNS Tunnel] [INFO]
// text". The client never logs its key; it does log the domain and each
// resolver, which for the built-in tunnel become stand-ins
// (dnstun.RedactBuiltin), as masked here as in the source.
type dnstunLogWriter struct{}

func (dnstunLogWriter) Write(p []byte) (int, error) {
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		if i := strings.Index(line, "] ["); i >= 0 {
			line = line[i+2:]
		}
		if line != "" {
			turnLog("[DNS Tunnel] %s", dnstun.RedactBuiltin(line))
		}
	}
	return len(p), nil
}

var dnstunSide = dnstun.NewSide()

// dnstunConfigJSON is the tunnel as a caller of DNSTunnelGet describes it. With
// no domains the built-in server is taken (dnstun.WithBuiltin), and the
// built-in resolvers always follow the caller's own: it passes only the
// network's DNS servers.
type dnstunConfigJSON struct {
	Domains    []string `json:"domains"`
	Key        string   `json:"key"`
	Method     int      `json:"method"`
	Resolvers  []string `json:"resolvers"`
	Forward    bool     `json:"forward"`
	TicketFile string   `json:"ticket_file"`
	Transport  string   `json:"transport"`
	TimeoutMs  int      `json:"timeout_ms"`
}

type dnstunResult struct {
	Status    string `json:"status"` // "ok" or "error"
	Code      int    `json:"code,omitempty"`
	Body      string `json:"body,omitempty"`
	Transport string `json:"transport,omitempty"` // "udp" or "tcp": the session's
	Reason    string `json:"reason,omitempty"`    // "config", "no_session", "request"
	Message   string `json:"message,omitempty"`
}

func dnstunResultJSON(r dnstunResult) string {
	b, _ := json.Marshal(r)
	return string(b)
}

// withoutURL strips the request URL from err: net/http wraps its errors in a
// *url.Error that prints the whole URL, and the init URL carries the user's
// config token in its path.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err
	}
	return err
}

// dnstunReason is the kind of a failed tunnel request, for the JSON answer and
// the log: "config", "no_session" or "request".
func dnstunReason(err error) string {
	switch {
	case errors.Is(err, dnstun.ErrConfig):
		return "config"
	case errors.Is(err, dnstun.ErrNotReady):
		return "no_session"
	}
	return "request"
}

// DNSTunnelGet fetches target through the DNS tunnel configJSON describes
// (JSON: domains, key, method — all three absent for the built-in server —,
// resolvers: tried before the built-in ones, forward, ticket_file: the app's
// private file for TLS session tickets, transport: "udp", "tcp" or
// "auto"/absent for both at once, see dnstun.Config, timeout_ms: the whole
// call's bound) with the request headers headersJSON (a JSON object of strings,
// or ""; the API wants X-App-Version, and Authorization for a session), and
// returns JSON {status, code, body, transport, reason, message}. It raises the
// tunnel when there is none and keeps it 30 s for a follow-up request. Blocking
// for up to timeout_ms, or without it about three and a half minutes (session
// plus request).
//
// The log names only the host and the outcome: the headers (Authorization) and
// the body (a config with its private key) are secrets.
func DNSTunnelGet(configJSON, target, headersJSON string) string {
	var cj dnstunConfigJSON
	if err := json.Unmarshal([]byte(configJSON), &cj); err != nil {
		return dnstunResultJSON(dnstunResult{Status: "error", Reason: "config", Message: "bad tunnel config"})
	}
	var headers map[string]string
	if strings.TrimSpace(headersJSON) != "" {
		if err := json.Unmarshal([]byte(headersJSON), &headers); err != nil {
			return dnstunResultJSON(dnstunResult{Status: "error", Reason: "config", Message: "bad headers"})
		}
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return dnstunResultJSON(dnstunResult{Status: "error", Reason: "config", Message: "bad url"})
	}
	cfg, err := dnstun.WithBuiltin(dnstun.Config{
		Domains:       cj.Domains,
		EncryptionKey: cj.Key,
		EncMethod:     cj.Method,
		Resolvers:     cj.Resolvers,
		Forward:       cj.Forward,
		TicketFile:    cj.TicketFile,
		Transport:     cj.Transport,
	})
	if err != nil {
		turnLog("[DNS Tunnel] %v", err)
		return dnstunResultJSON(dnstunResult{Status: "error", Reason: "config", Message: err.Error()})
	}
	ctx := context.Background()
	if cj.TimeoutMs > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(cj.TimeoutMs)*time.Millisecond)
		defer cancel()
	}
	resp, err := dnstunGet(ctx, cfg, target, headers)
	if err != nil {
		return dnstunResultJSON(dnstunResult{Status: "error", Reason: dnstunReason(err), Message: err.Error()})
	}
	return dnstunResultJSON(dnstunResult{Status: "ok", Code: resp.Status, Body: string(resp.Body), Transport: resp.Transport})
}

// dnstunGet fetches target through the side channel's tunnel cfg describes
// (already completed by dnstun.WithBuiltin). Its error keeps its kind
// (dnstunReason) but not the URL.
func dnstunGet(ctx context.Context, cfg dnstun.Config, target string, headers map[string]string) (dnstun.Response, error) {
	host := "?"
	if u, err := url.Parse(target); err == nil {
		host = u.Host
	}
	start := time.Now()
	turnLog("[DNS Tunnel] GET %s via %d resolver(s)", host, len(cfg.Resolvers))
	resp, err := dnstunSide.Get(ctx, cfg, target, headers)
	took := time.Since(start).Round(100 * time.Millisecond)
	if err != nil {
		reason := dnstunReason(err)
		err = withoutURL(err)
		turnLog("[DNS Tunnel] GET %s failed after %s (%s): %v", host, took, reason, err)
		return dnstun.Response{}, err
	}
	turnLog("[DNS Tunnel] GET %s: HTTP %d, %d bytes in %s over %s", host, resp.Status, len(resp.Body), took, resp.Transport)
	return resp, nil
}

// DNSTunnelClose takes the side channel's session down at once.
func DNSTunnelClose() {
	dnstunSide.Close()
}
