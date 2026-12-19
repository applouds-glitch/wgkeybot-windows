// Package vless is the app side of the VLESS way (Xray-core): the
// subscription the panel serves, fetched as the Happ client fetches it, the
// last good copy to fall back on, and what a connect takes it from. A port of
// Android's ui/.../xray (XraySubscription.kt, SubscriptionFallback.kt,
// ConnectSource.kt, XrayDeviceId.kt; 2026-12-11..13, cefbcc6c, 57006bd9,
// 77b3aaf9, 10e51a86), kept free of Windows so that the host tests run it:
// the encrypted file (DPAPI), the machine's id and the OS version come from
// winbridge.
//
// The subscription URL, the body (UUIDs and keys), its headers and the device
// id never reach a log line, an error text or a panic: an error says what
// went wrong by class ("timeout", "HTTP 503"), never with a value.
package vless

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/wgkeybot/windows/pkg/xrayconf"
)

// HappUserAgent is the User-Agent of the request: Happ's, the version on
// Android's test phone on 2026-12-11. WHY "as Happ" (live, the Remnawave
// panel): it answers the Xray JSON — an array of complete configs, one per
// server, each with a "remarks" name — only to a Happ User-Agent together with
// x-hwid and the device headers. Without x-hwid it answers a one-entry stub
// "App not supported"; with any other User-Agent, base64 vless:// links that
// Xray-core cannot run as they are.
const HappUserAgent = "Happ/4.8.0"

// MaxBodyBytes caps the body: a panel's answer is kilobytes (xrayconf takes
// no more either).
const MaxBodyBytes = xrayconf.MaxBodySize

// Attempts at the panel's own address. WHY the retries (Android, 2026-12-11):
// the panel's host drops connections now and then — on the phone 3 of 8
// requests ended in a 10 s connect timeout, the others answered in 0.3 s — so
// a short connect timeout, a few attempts, and no pause in between.
const Attempts = 3

// SpareAttempts at the panel's spare address (fallback-url), after Attempts
// at its own: fewer, since the spare is another host, and a connect without a
// usable copy waits for all of them.
const SpareAttempts = 2

// The timeouts of one attempt, as Android's HttpURLConnection has them: the
// connect (a healthy panel connects in ~0.3 s; a dropped SYN is cut off after
// this rather than the 10 s that cost a connect half its patience), and the
// read: the longest wait for the TLS handshake, the response or the next
// bytes of the body.
const (
	ConnectTimeout = 4 * time.Second
	ReadTimeout    = 10 * time.Second
)

// StubRemark is the remark of the stub a panel serves an app or device it did
// not accept.
const StubRemark = "App not supported"

// The response headers the panel answers with.
const (
	// HeaderRouting carries the panel's Happ routing profile
	// (happ://routing/add/<base64>), kept with the copy (pkg/happrouting).
	HeaderRouting = "routing"
	// HeaderFallback names the panel's spare address (fallback.go).
	HeaderFallback = "fallback-url"
	// The headers a Remnawave panel sets beside an answer it gives no
	// servers in (its subscription.service.ts, read 2026-12-12; not seen
	// live): the first when the user has as many devices as allowed and this
	// x-hwid is not one of them, the second when the request named no usable
	// x-hwid. x-hwid-limit comes with both and tells them apart from nothing.
	headerMaxDevices   = "x-hwid-max-devices-reached"
	headerNotSupported = "x-hwid-not-supported"
)

// Kind is why there is no usable body; each has its own text (Message).
type Kind int

const (
	// Unreachable: no answer, or one that was not 2xx.
	Unreachable Kind = iota
	// Refused: the panel's stub or its header: it did not accept this app
	// or device.
	Refused
	// Unusable: an answer, but no server in it Xray-core could take.
	Unusable
	// DeviceLimit: the panel's device limit is reached, by its own header.
	DeviceLimit
)

func (k Kind) String() string {
	switch k {
	case Unreachable:
		return "unreachable"
	case Refused:
		return "refused"
	case Unusable:
		return "unusable"
	case DeviceLimit:
		return "device limit"
	}
	return fmt.Sprintf("kind %d", int(k))
}

// Message is the user's text for a failure of kind (Android's wgk_vless_failed_*
// strings, word for word), for a connect and for the server list alike.
func Message(kind Kind) string {
	switch kind {
	case Refused:
		return "Подписка VLESS не приняла это устройство: возможно, исчерпан лимит устройств."
	case Unusable:
		return "Список серверов VLESS не удалось прочитать. Обновите его или подключитесь через «Белые списки»."
	case DeviceLimit:
		return "Достигнут лимит устройств подписки VLESS, это устройство не добавлено. " +
			"Освободите место, удалив другое устройство, или подключитесь через «Белые списки»."
	default:
		return "Не удалось загрузить список серверов VLESS, сохранённой копии нет. " +
			"Проверьте подключение и попробуйте снова или подключитесь через «Белые списки»."
	}
}

// FetchError is a subscription that could not be had: its Kind and a detail
// safe to log (a class, a status, a count — never the URL or the body).
type FetchError struct {
	Kind   Kind
	Detail string
	// Retryable: another attempt may answer (no answer at all, or a 5xx).
	Retryable bool
}

func (e *FetchError) Error() string { return e.Detail }

// KindOf is err's Kind, Unreachable for an error that is no FetchError.
func KindOf(err error) Kind {
	var fe *FetchError
	if errors.As(err, &fe) {
		return fe.Kind
	}
	return Unreachable
}

// refusalByHeaders is the panel's refusal as its headers state it, nil when
// they state none. WHY the headers and not the body (Android, 2026-12-12):
// what a refusal's body holds is the operator's setting — nothing at all, or
// a stub of one server under a name of the operator's own, which refuseStub
// knows only for a missing x-hwid; a limit's stub passed for a subscription,
// replaced the saved copy and failed the probe as a dead server. The limit
// goes first: it is the one the user can do something about.
func refusalByHeaders(maxDevicesReached, notSupported string) *FetchError {
	switch {
	case isTrue(maxDevicesReached):
		return &FetchError{Kind: DeviceLimit, Detail: "the panel says its device limit is reached (" + headerMaxDevices + ")"}
	case isTrue(notSupported):
		return &FetchError{Kind: Refused, Detail: "the panel says it got no usable device id (" + headerNotSupported + ")"}
	}
	return nil
}

func isTrue(v string) bool { return strings.EqualFold(strings.TrimSpace(v), "true") }

// fallsBackToCopy says whether a connect may run on the saved copy after a
// failure of kind. Not after the device limit: the copy is from when this
// device still had its slot, and running on it would say nothing while the
// panel says no (Android, the user's call, 2026-12-12).
func fallsBackToCopy(kind Kind) bool { return kind != DeviceLimit }

// ListServers is the servers in body, by their remarks, or a FetchError: none
// at all (base64 links, an error page, broken JSON) is Unusable; the panel's
// stub is Refused. Asked of xrayconf itself (index -1 only lists), so the
// names are the ones a connect picks from.
func ListServers(body string) ([]string, error) {
	listing := xrayconf.Prepare([]byte(body), -1, xrayconf.Options{})
	if listing.Count <= 0 {
		return nil, &FetchError{Kind: Unusable, Detail: "no server in the subscription: " + listing.Error}
	}
	if err := refuseStub(listing.Count, listing.Remarks); err != nil {
		return nil, err
	}
	return listing.Remarks, nil
}

// refuseStub refuses a listing that is the panel's stub rather than a
// subscription: exactly one config, remarked StubRemark. Android, 2026-12-11,
// live: a Remnawave panel with its HWID device limit on answers a request
// without x-hwid with HTTP 200 and that stub, a VLESS outbound to port 1. Run
// as a config it only fails the probe 20 s later, which reads as a dead
// server; kept as the saved copy it would replace a good one. A subscription
// of several configs, one of them so named, is the provider's own business.
func refuseStub(count int, remarks []string) error {
	if count != 1 || len(remarks) == 0 || !strings.EqualFold(strings.TrimSpace(remarks[0]), StubRemark) {
		return nil
	}
	return &FetchError{Kind: Refused, Detail: `the panel sent its "` + StubRemark + `" stub`}
}

// Device is what the request says about this computer, as Happ does
// (Android's deviceHeaders): the id (deviceid.go), the OS version and the
// model.
type Device struct {
	ID        string
	OSVersion string
	Model     string
}

// String keeps the id out of a log line that prints a Device.
func (d Device) String() string {
	return fmt.Sprintf("Device{ID:<hidden>, OSVersion:%q, Model:%q}", d.OSVersion, d.Model)
}

// UsableModel is v, the model as the firmware names it (SMBIOS
// SystemProductName), or "" when it is one of the placeholders firmware
// writes in its place: those say nothing of the device.
func UsableModel(v string) string {
	v = strings.TrimSpace(v)
	switch strings.ToLower(v) {
	case "", "system product name", "to be filled by o.e.m.", "default string", "not applicable",
		"none", "not specified", "undefined", "x.x", "o.e.m.":
		return ""
	}
	return v
}

// deviceOS is x-device-os: the panel lists the device under it.
const deviceOS = "Windows"

// deviceHeaders are the headers Happ sends beside the User-Agent, in order;
// none without an id. The version and the model come from the system and are
// not ours to trust: everything outside printable ASCII (CR and LF too,
// which would split the header) is dropped, and a value left empty drops its
// header.
func deviceHeaders(d Device) [][2]string {
	id := headerSafe(d.ID)
	if id == "" {
		return nil
	}
	h := [][2]string{{"x-hwid", id}, {"x-device-os", deviceOS}}
	if v := headerSafe(d.OSVersion); v != "" {
		h = append(h, [2]string{"x-ver-os", v})
	}
	if v := headerSafe(d.Model); v != "" {
		h = append(h, [2]string{"x-device-model", v})
	}
	return h
}

func headerSafe(v string) string {
	var b strings.Builder
	for _, r := range v {
		if r >= ' ' && r <= '~' {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// withRetries runs block up to attempts times while it fails with a
// retryable FetchError; the last error is returned, and onRetry hears of each
// failure before the next attempt. No pause in between: the drops seen were
// of a single connection, and the next one answered. A cancelled ctx ends it
// at once.
func withRetries[T any](ctx context.Context, attempts int, onRetry func(attempt int, err *FetchError), block func(attempt int) (T, error)) (T, error) {
	for attempt := 1; ; attempt++ {
		v, err := block(attempt)
		if err == nil {
			return v, nil
		}
		var fe *FetchError
		if attempt >= attempts || ctx.Err() != nil || !errors.As(err, &fe) || !fe.Retryable {
			return v, err
		}
		if onRetry != nil {
			onRetry(attempt, fe)
		}
	}
}

// Response is an answer: the body, and the routing and fallback-url headers
// as sent (none of them ever logged).
type Response struct {
	Body     string
	Routing  string
	Fallback string
}

// Fetcher asks the panel.
type Fetcher struct {
	// Client does the requests; nil: one of its own (fetchClient).
	Client *http.Client
	// UserAgent stands in for HappUserAgent when not empty (a bench).
	UserAgent string
	// Device is what the request says about this computer.
	Device Device
	// Logf takes the log lines (counts and classes only); nil: none.
	Logf func(format string, args ...any)

	once   sync.Once
	client *http.Client
}

func (f *Fetcher) logf(format string, args ...any) {
	if f.Logf != nil {
		f.Logf(format, args...)
	}
}

// httpClient is Client, or the request's own client, with redirects followed
// only to https whichever it is: the subscription's keys go nowhere else.
func (f *Fetcher) httpClient() *http.Client {
	f.once.Do(func() {
		if f.Client == nil {
			f.client = fetchClient()
			return
		}
		c := *f.Client
		c.CheckRedirect = httpsRedirectsOnly
		f.client = &c
	})
	return f.client
}

// errRedirectOffHTTPS: the panel sent the request on to an address that is
// not https; the subscription's keys are not sent there.
var errRedirectOffHTTPS = errors.New("redirect off https")

// fetchClient is the request's own client: direct (no proxy from the
// environment: the panel is asked by the app, as Happ asks it), a fresh
// connection per attempt (the drops this retries were of a connection), the
// timeouts above, and redirects followed only to https.
func fetchClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: ConnectTimeout}).DialContext,
			TLSHandshakeTimeout:   ReadTimeout,
			ResponseHeaderTimeout: ReadTimeout,
			DisableKeepAlives:     true,
			ForceAttemptHTTP2:     true,
		},
		CheckRedirect: httpsRedirectsOnly,
	}
}

// httpsRedirectsOnly follows a redirect only to https, and at most ten.
func httpsRedirectsOnly(req *http.Request, via []*http.Request) error {
	if !strings.EqualFold(req.URL.Scheme, "https") {
		return errRedirectOffHTTPS
	}
	if len(via) >= 10 {
		return errors.New("too many redirects")
	}
	return nil
}

// fetchOnce is one request to rawURL; attempt names it in the log line.
func (f *Fetcher) fetchOnce(ctx context.Context, rawURL, attempt string) (Response, error) {
	if !isHTTPSURL(rawURL) {
		return Response{}, &FetchError{Kind: Unreachable, Detail: "the URL is not an https address"}
	}
	// The read timeout covers the body too, from one read to the next.
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return Response{}, &FetchError{Kind: Unreachable, Detail: "the URL is not usable"}
	}
	ua := f.UserAgent
	if ua == "" {
		ua = HappUserAgent
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "application/json")
	for _, h := range deviceHeaders(f.Device) {
		req.Header.Set(h[0], h[1])
	}
	started := time.Now()
	resp, err := f.httpClient().Do(req)
	if err != nil {
		return Response{}, &FetchError{Kind: Unreachable, Retryable: ctx.Err() == nil || isTimeout(err),
			Detail: fmt.Sprintf("%s after %d ms", errClass(err), time.Since(started).Milliseconds())}
	}
	defer resp.Body.Close()
	// Before the status and the body: neither is the same from panel to
	// panel for a refusal (refusalByHeaders).
	if fe := refusalByHeaders(resp.Header.Get(headerMaxDevices), resp.Header.Get(headerNotSupported)); fe != nil {
		return Response{}, fe
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return Response{}, &FetchError{Kind: Unreachable, Detail: fmt.Sprintf("HTTP %d", resp.StatusCode),
			Retryable: resp.StatusCode >= 500}
	}
	body, err := readCapped(resp.Body, MaxBodyBytes, func() { cancel(errReadTimeout) }, ReadTimeout)
	if err != nil {
		var fe *FetchError
		if errors.As(err, &fe) {
			return Response{}, fe
		}
		if errors.Is(context.Cause(ctx), errReadTimeout) {
			err = errReadTimeout
		}
		return Response{}, &FetchError{Kind: Unreachable, Retryable: true,
			Detail: fmt.Sprintf("%s reading the body after %d ms", errClass(err), time.Since(started).Milliseconds())}
	}
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "none"
	}
	f.logf("VLESS subscription: HTTP %d, %d bytes in %d ms (attempt %s), content type %s",
		resp.StatusCode, len(body), time.Since(started).Milliseconds(), attempt, headerSafe(ct))
	return Response{
		Body:     string(body),
		Routing:  resp.Header.Get(HeaderRouting),
		Fallback: resp.Header.Get(HeaderFallback),
	}, nil
}

// errReadTimeout: no byte of the body for ReadTimeout.
var errReadTimeout = errors.New("read timeout")

// readCapped is all of r, or an Unusable FetchError once it passes cap bytes;
// stall runs when no byte came for idle (the caller cancels the request).
func readCapped(r io.Reader, cap int, stall func(), idle time.Duration) ([]byte, error) {
	timer := time.AfterFunc(idle, stall)
	defer timer.Stop()
	var out []byte
	buf := make([]byte, 16<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			timer.Reset(idle)
			if len(out)+n > cap {
				return nil, &FetchError{Kind: Unusable, Detail: fmt.Sprintf("the subscription is larger than %d MiB", cap>>20)}
			}
			out = append(out, buf[:n]...)
		}
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// fetchUsable is an answer from rawURL in up to attempts tries, and the
// servers in it; a body Xray cannot run fails as ListServers does, or for want
// of one config that prepares (nothingPrepares): only what a connect can run
// on replaces the good copy. spare: the panel's spare address, for the log
// lines only.
func (f *Fetcher) fetchUsable(ctx context.Context, rawURL string, attempts int, spare bool) (Response, []string, error) {
	which := ""
	if spare {
		which = "spare address, "
	}
	resp, err := withRetries(ctx, attempts, func(attempt int, fe *FetchError) {
		f.logf("VLESS subscription: %sattempt %d/%d failed (%s), trying again", which, attempt, attempts, fe.Detail)
	}, func(attempt int) (Response, error) {
		name := fmt.Sprint(attempt)
		if spare {
			name += ", spare address"
		}
		return f.fetchOnce(ctx, rawURL, name)
	})
	if err != nil {
		return Response{}, nil, err
	}
	remarks, err := ListServers(resp.Body)
	if err != nil {
		return Response{}, nil, err
	}
	if problem := nothingPrepares(resp.Body, len(remarks)); problem != "" {
		return Response{}, nil, &FetchError{Kind: Unusable, Detail: "no config Xray can run: " + problem}
	}
	return resp, remarks, nil
}

// nothingPrepares is "" when at least one of body's count configs prepares for
// Xray, else why the first did not (iOS 27d7d83). ListServers only lists them:
// a config with outbounds that are none would replace the good copy, and every
// connect would fail until a refresh by hand. xrayconf's errors never quote
// the body.
func nothingPrepares(body string, count int) string {
	first := ""
	for i := range count {
		prepared := xrayconf.Prepare([]byte(body), i, xrayconf.Options{})
		if prepared.Error == "" && prepared.Config != "" {
			return ""
		}
		if first == "" {
			first = cmp.Or(prepared.Error, "empty config")
		}
	}
	return first
}

// isHTTPSURL: an https URL with a host (Android's XrayOverrides.isHttpsUrl).
func isHTTPSURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && strings.EqualFold(u.Scheme, "https") && u.Hostname() != ""
}

// IsSubscriptionURL says whether s can be a subscription's address: what
// the API hands out is taken only when it is one (an https URL with a host).
func IsSubscriptionURL(s string) bool { return isHTTPSURL(strings.TrimSpace(s)) }

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errReadTimeout) || (errors.As(err, &ne) && ne.Timeout())
}

// errClass names what err is without anything of what it carries: a
// *url.Error, a *net.OpError and a *net.DNSError all quote the host or the
// whole URL, whose path names the user.
func errClass(err error) string {
	var (
		dnsErr  *net.DNSError
		opErr   *net.OpError
		uaErr   x509.UnknownAuthorityError
		hostErr x509.HostnameError
		certErr x509.CertificateInvalidError
		recErr  tls.RecordHeaderError
	)
	switch {
	case errors.Is(err, errRedirectOffHTTPS):
		return "redirect off https"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case isTimeout(err):
		return "timeout"
	case errors.As(err, &dnsErr):
		if dnsErr.IsNotFound {
			return "no such host"
		}
		return "name lookup failed"
	case errors.As(err, &uaErr), errors.As(err, &hostErr), errors.As(err, &certErr):
		return "certificate not accepted"
	case errors.As(err, &recErr):
		return "not a TLS server"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "connection closed"
	case errors.As(err, &opErr):
		return opErr.Op + " failed"
	}
	for {
		next := errors.Unwrap(err)
		if next == nil {
			return fmt.Sprintf("%T", err)
		}
		err = next
	}
}
