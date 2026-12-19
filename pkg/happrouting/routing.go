// wgkeybot (not upstream).

package happrouting

import "strings"

// The pure part of ui/src/main/java/com/wireguard/android/xray/XrayRouting.kt:
// what a subscription fetch does to the stored profile (AfterFetch), its log
// line (Describe) and the codes a cut holds (WantedCodes). The refusal mark,
// the background sync, the bounded wait and the screen's status are Swift's.

// Header is the subscription response header the profile comes in.
const Header = "routing"

// Change is what a fetch did to the stored profile, for the log line.
type Change string

const (
	// ChangeNone: no header, and none was stored.
	ChangeNone Change = "none"
	// ChangeSet: a profile, new or changed.
	ChangeSet Change = "set"
	// ChangeSame: the same profile as stored.
	ChangeSame Change = "same"
	// ChangeOff: happ://routing/off — the panel turned routing off.
	ChangeOff Change = "off"
	// ChangeDropped: no header any more; the stored profile is dropped.
	ChangeDropped Change = "dropped"
	// ChangeUnreadable: a header that is no profile; the stored one, if any, is kept.
	ChangeUnreadable Change = "unreadable"
)

// AfterFetchResult is the profile JSON to keep after a fetch ("" none), and why.
type AfterFetchResult struct {
	ProfileJSON string
	Change      Change
}

// AfterFetch is the profile to keep after a successful fetch whose routing
// header was header, the stored one being previousJSON:
//   - a profile: it (set, or same);
//   - happ://routing/off: none;
//   - no header: none — the panel is the source of truth, and rules nobody
//     sends any more must not go on steering the traffic; but an answer from
//     the panel's spare address (fromSpare) without the header keeps the
//     stored one: a static copy on another host may send no headers at all;
//   - a header that is no profile: the stored one stays.
//
// Only a fetch that gave a usable body gets here; a failed one changes nothing.
func AfterFetch(header, previousJSON string, fromSpare bool) AfterFetchResult {
	previous := ""
	if p := FromJSON(previousJSON); p != nil {
		previous = p.JSON()
	}
	if kotlinTrim(header) == "" {
		if fromSpare {
			if previous == "" {
				return AfterFetchResult{"", ChangeNone}
			}
			return AfterFetchResult{previous, ChangeSame}
		}
		if previous == "" {
			return AfterFetchResult{"", ChangeNone}
		}
		return AfterFetchResult{"", ChangeDropped}
	}
	if HeaderTurnsOff(header) {
		return AfterFetchResult{"", ChangeOff}
	}
	p := FromHeader(header)
	if p == nil {
		return AfterFetchResult{previous, ChangeUnreadable}
	}
	j := p.JSON()
	if j == previous {
		return AfterFetchResult{j, ChangeSame}
	}
	return AfterFetchResult{j, ChangeSet}
}

// Describe is the log line for r: the change and the profile's Summary.
func Describe(r AfterFetchResult) string {
	summary := ""
	if p := FromJSON(r.ProfileJSON); p != nil {
		summary = p.Summary()
	}
	switch r.Change {
	case ChangeNone:
		return "no routing profile"
	case ChangeSet:
		return "routing profile " + summary
	case ChangeSame:
		return "routing profile unchanged (" + summary + ")"
	case ChangeOff:
		return "the panel turned routing off; the saved profile is dropped"
	case ChangeDropped:
		return "no routing header any more; the saved profile is dropped"
	default:
		var b strings.Builder
		b.WriteString("the routing header is not a Happ profile; ")
		if summary != "" {
			b.WriteString("keeping the saved one (" + summary + ")")
		} else {
			b.WriteString("none saved")
		}
		return b.String()
	}
}

// WantedCodes are the geo codes a cut must hold for p applied to the configs
// of the subscription bodies: the profile's and the configs' own, by file.
// The same at every sync and at connect, so none undoes another's cut.
func WantedCodes(p *Profile, bodies ...string) CodeMap {
	maps := []CodeMap{p.GeoCodes()}
	for _, b := range bodies {
		maps = append(maps, SubscriptionGeoCodes(b))
	}
	return MergeCodes(maps...)
}
