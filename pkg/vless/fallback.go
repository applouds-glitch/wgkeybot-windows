package vless

import (
	"context"
	"errors"
	"strings"
)

// The panel's spare address for the subscription: the fallback-url response
// header, which Happ reads (Android SubscriptionFallback.kt, 2026-12-12, the
// user's call, after Happ 4.14: when the request to the subscription's own
// address fails, Happ asks the one this header named in an earlier answer,
// without the part after '#').
//
// WHY: the panel's host drops connections, and a whitelist can drop it
// altogether; the panel's operator can name a second host (another domain, a
// CDN) for the same subscription, and the app takes it with every good
// answer.
//
// Not taken from Happ: new-url/new-domain, which move the subscription for
// good. The address comes from our API with every config refresh, which has
// its own ways round a block (mirror, DNS tunnel); moving it is the API's job.
//
// The address is a secret like the subscription's own (its path names the
// user): kept only inside the encrypted copy, never logged.

// maxFallbackLength: past this, a header is no address.
const maxFallbackLength = 2048

// parseFallback is the spare address in header, "" when there is none to use:
// not https, too long, with a control character, or primary itself. What
// follows '#' is dropped: Happ reads its own options for the request from
// there, which this app does not take, and no server ever sees it.
func parseFallback(header, primary string) string {
	v := strings.TrimSpace(header)
	if i := strings.IndexByte(v, '#'); i >= 0 {
		v = v[:i]
	}
	v = strings.TrimSpace(v)
	if v == "" || len(v) > maxFallbackLength {
		return ""
	}
	for _, r := range v {
		if r <= ' ' || r == 0x7f {
			return ""
		}
	}
	if !isHTTPSURL(v) || v == primary {
		return ""
	}
	return v
}

// fallbackChange is what an answer did to the kept address, for the log line.
type fallbackChange int

const (
	fallbackNone fallbackChange = iota
	fallbackSet
	fallbackSame
	fallbackDropped
	fallbackUnreadable
)

// fallbackAfter is the spare address to keep after a usable answer.
type fallbackAfter struct {
	address string
	change  fallbackChange
}

// fallbackAfterFetch is the spare address to keep after a usable answer whose
// header was header, kept being the one kept so far:
//   - an address: it;
//   - no header in an answer from the panel's own address: none. The panel is
//     the source of truth, as for the routing profile: an address nobody
//     names any more is not asked;
//   - no header in an answer from the spare itself (fromSpare): the kept one.
//     A static copy on a CDN may send no headers of its own at all;
//   - a header that is no usable address: the kept one, so a typo on the
//     panel's side does not take the spare away.
func fallbackAfterFetch(header, kept, primary string, fromSpare bool) fallbackAfter {
	sent := parseFallback(header, primary)
	blank := strings.TrimSpace(header) == ""
	next := kept
	switch {
	case sent != "":
		next = sent
	case blank && !fromSpare:
		next = ""
	}
	var change fallbackChange
	switch {
	case sent != "":
		change = fallbackSet
		if sent == kept {
			change = fallbackSame
		}
	case next == "" && kept != "":
		change = fallbackDropped
	case blank:
		change = fallbackNone
		if next != "" {
			change = fallbackSame
		}
	default:
		change = fallbackUnreadable
	}
	return fallbackAfter{address: next, change: change}
}

// describe is the log line's part; never the address.
func (a fallbackAfter) describe() string {
	switch a.change {
	case fallbackSet:
		return "the panel names a spare address"
	case fallbackSame:
		return "spare address unchanged"
	case fallbackDropped:
		return "no spare address any more"
	case fallbackUnreadable:
		if a.address != "" {
			return "the " + HeaderFallback + " header is no https address; keeping the saved one"
		}
		return "the " + HeaderFallback + " header is no https address; none saved"
	}
	return "no spare address"
}

// triesSpare says whether a failure of the panel's own address sends the
// request to the spare one: no answer, not 2xx, or nothing Xray can run. Not
// a refusal (Refused, DeviceLimit): the panel did answer, about this device,
// and the spare serves the same panel.
func triesSpare(kind Kind) bool { return kind == Unreachable || kind == Unusable }

// fetchWithSpare is primary's result, or spare's after primary failed in a
// way triesSpare takes, and whether it came from the spare. When both fail
// the panel's own failure is returned, unless the spare refused this device:
// that is the answer the user can do something about. onSpare hears of the
// switch before the spare is asked. A cancelled ctx asks no spare.
func fetchWithSpare[T any](ctx context.Context, primary func() (T, error), spare func() (T, error), onSpare func(*FetchError)) (T, bool, error) {
	v, err := primary()
	if err == nil {
		return v, false, nil
	}
	var failure *FetchError
	if spare == nil || ctx.Err() != nil || !errors.As(err, &failure) || !triesSpare(failure.Kind) {
		return v, false, err
	}
	if onSpare != nil {
		onSpare(failure)
	}
	sv, serr := spare()
	if serr == nil {
		return sv, true, nil
	}
	var sfe *FetchError
	if errors.As(serr, &sfe) && !triesSpare(sfe.Kind) {
		return sv, false, serr
	}
	return v, false, err
}
