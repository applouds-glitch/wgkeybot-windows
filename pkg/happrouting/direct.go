// wgkeybot (not upstream).

package happrouting

import (
	"net/netip"
	"strings"
)

// DirectCIDRs: the profile's DirectIp entries the tunnel leaves out (Swift:
// NEIPv4Settings.excludedRoutes), as Happ does for a server it runs as
// delivered (the owner's call, 2026-12-13: the profile is not merged into a
// full-JSON server's config; it only names the geo files, the VPN's DNS
// server and these routes).
//
// Happ (decompiled APK, su/happ/proxyutility/service/HappVpnService.java
// 598-614, Android 13+ only): it keeps the DirectIp entries that
// defpackage/xa9.z() accepts — a bare IPv4 address (a full-match dotted-quad
// regex, xa9.java:897) or a bare IPv6 address (xa9.w(), xa9.java:854-863) —
// and passes each to builder.excludeRoute(l90.t(entry)), which makes a /32
// (or /128) prefix of it (l90.java:1526-1561; its CIDR branch is never
// reached, as xa9.z() refuses anything with a "/"). So Happ excludes single
// addresses only: CIDRs, geoip:/ext: codes and anything else stay in the
// tunnel. It skips no private or special range.
//
// Here, by default the same, with these changes:
//   - IPv4 only: the iOS TUN carries no IPv6, so an IPv6 address has no
//     route to leave out;
//   - 0.0.0.0 is skipped (no host; a /32 route to it means nothing);
//   - an entry overlapping the TUN's own network (tunCIDR, default
//     DefaultTunCIDR) is skipped: excluding the TUN's address would cut the
//     tunnel off from itself;
//   - an address Go's parser refuses (leading zeros: Happ's regex takes
//     "010.0.0.1", which Java then reads as 10.0.0.1) is skipped;
//   - with includeCIDRs (not Happ's: an option for the owner), IPv4 CIDRs
//     count too, masked to their network (10.1.2.3/8 → 10.0.0.0/8), never
//     shorter than /8 (no route that takes a large part of the Internet, and
//     none that covers all of it, out of the tunnel).
//
// Duplicates are dropped, the profile's order kept, at most MaxDirectCIDRs.
// skipped counts every other entry (codes, IPv6, CIDRs unless asked for,
// unparsable, overlapping, past the cap).
//
// The values are the provider's data: Swift gets them, logs carry counts only.
func DirectCIDRs(p *Profile, tunCIDR string, includeCIDRs bool) (cidrs []string, skipped int) {
	cidrs = []string{}
	if p == nil {
		return cidrs, 0
	}
	tun, err := netip.ParsePrefix(strings.TrimSpace(tunCIDR))
	if err != nil || !tun.Addr().Is4() {
		tun = netip.MustParsePrefix(DefaultTunCIDR)
	}
	tun = tun.Masked()
	seen := map[netip.Prefix]bool{}
	for _, raw := range p.DirectIP {
		pfx, ok := directPrefix(kotlinTrim(raw), includeCIDRs)
		if !ok || pfx.Overlaps(tun) || seen[pfx] || len(cidrs) >= MaxDirectCIDRs {
			skipped++
			continue
		}
		seen[pfx] = true
		cidrs = append(cidrs, pfx.String())
	}
	return cidrs, skipped
}

// MaxDirectCIDRs caps DirectCIDRs (a profile's DirectIp holds at most
// MaxEntries entries; iOS takes excluded routes by the hundred).
const MaxDirectCIDRs = 256

// DefaultTunCIDR is the iOS TUN's own network (its address 172.19.0.1).
const DefaultTunCIDR = "172.19.0.0/30"

// directPrefix is e as a prefix to leave out of the tunnel, see DirectCIDRs.
func directPrefix(e string, includeCIDRs bool) (netip.Prefix, bool) {
	if strings.Contains(e, "/") {
		if !includeCIDRs {
			return netip.Prefix{}, false
		}
		pfx, err := netip.ParsePrefix(e)
		if err != nil || !pfx.Addr().Is4() || pfx.Bits() < 8 {
			return netip.Prefix{}, false
		}
		return pfx.Masked(), true
	}
	a, err := netip.ParseAddr(e)
	if err != nil || !a.Is4() || a.IsUnspecified() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, 32), true
}
