// wgkeybot (not upstream).

// Package happrouting applies a panel's Happ routing profile to the VLESS
// (Xray) config the extension runs: the profile in the subscription's
// response header `routing: happ://routing/add/<base64>` (or `onadd`), the geo
// files it names (Geoipurl, Geositeurl) cut down to the codes in use
// (UseChunkFiles), and the rules written into the server's config before
// xrayconf.Prepare.
//
// ON WINDOWS (wgkeybot-windows, 2026-12-13): this package is the iOS one
// (wgkeybot-ios e2e1886) as it stands. winbridge, Go itself, plays Swift's
// part below: it fetches the subscription and the geo files and calls the Go
// functions directly instead of the tnl* bridge exports; the sequences and
// their JSON are the same.
//
// DIVERGENCE FROM ANDROID (2026-12-13, the lead's call): Android implements
// this in Kotlin (ui/src/main/java/com/wireguard/android/xray/
// HappRoutingProfile.kt, HappRouting.kt, XrayRouting.kt, XrayGeoFiles.kt,
// GeoDat.kt). On iOS the pure logic is here, in Go, next to xrayconf, where
// `go test` pins it (Swift tests cannot run without a simulator), and Swift
// only fetches the header, downloads the files named here, stores two
// strings, and calls the bridge. The Kotlin code is the specification:
// behaviour is kept identical, and its JVM tests are ported as Go tests (each
// names its Kotlin original). Where this port departs from it, the place says
// DEVIATION; the list:
//   - regexp: entries are checked with Go's RE2 (what Xray compiles them
//     with), not java.util.regex: an entry only Java takes is dropped, one
//     only RE2 takes is kept;
//   - FakeDNS follows the Happ client, not our Android app (the owner's
//     call, 2026-12-13; fakedns.go names what was read in the decompiled
//     Happ APK): "fakedns" first in dns.servers with the proxy then direct
//     sites as its domains, Happ's pool (198.18.0.0/15, 10000 names), UseIP
//     on the direct freedom when it has settings, Happ's sniffing replacing
//     the provider's. Android's HappRouting.applyFakeDns writes a bare
//     "fakedns" server, a 65535 pool, no UseIP and keeps the provider's
//     sniffing: a DEVIATION from our Android app until the owner syncs it.
//     FakeDNS is also on when the server's config has its own "fakedns" dns
//     server (ConfigHasFakeDNS), the profile's flag off: Android's dns
//     rewrite drops that server (seen on a device, 2026-12-13).
//     Two inputs are ours: "ipv6" (Happ writes no IPv6 pool; the iOS TUN is
//     IPv4-only, so false unless Swift says so) and "fake_pool_size" (0:
//     Happ's 10000; every name held costs the 50 MB extension heap, see
//     TestMeasureFakePool). There is no debug override (Android's
//     xrayfakedns knob): FakeDNS is the profile's, and the id does not take
//     an override into account as Android's key does;
//   - the geo state is a string Swift keeps, not geo_state.json in the asset
//     directory (same content and format);
//   - the download is Swift's: it writes <file>.download into the asset
//     directory, and AcceptDownload makes the checks the Kotlin download made
//     (at most 64 MiB, first byte 0x0A) before renaming it over the original;
//   - the profile's canonical JSON (and so its id) is this package's own
//     encoding, not org.json's byte for byte: ids are not Android's;
//   - JSON is read strictly (encoding/json), not with org.json's leniency
//     (single quotes, comments, unquoted keys);
//   - prefix digits of a CIDR are ASCII only (Kotlin's isDigit takes any
//     Unicode digit, which Xray would then refuse).
//
// # Default calling sequence (Swift): "as Happ"
//
// The owner's call, 2026-12-13, after reading how the Happ client runs a
// subscription of full Xray JSON configs (decompiled APK, to9.java m(), and
// the iOS Tunnel binary): the routing profile is NOT merged into the
// server's config. The server runs as its provider delivered it, through
// xrayconf.Prepare alone (which, like Happ, drops the top-level "geodata"
// key, sets the log, replaces the local inbounds with the tun and leaves
// dns, fakedns, sniffing, routing and outbounds as they are). The profile
// keeps only what Happ gives it for such a server: the geo files (Xray's
// asset directory), the VPN's DNS server, and its DirectIp addresses left
// out of the tunnel (Happ, Android 13+: HappVpnService.java 598-614).
//
//  1. After every fetch: tnlHappRoutingProfile as below (step 1): store
//     "profile", download the planned files; then tnlHappRoutingSyncGeo as
//     below (step 2), with the subscription's bodies — the cut keeps the
//     codes the servers' own routing rules and dns servers read
//     (SubscriptionGeoCodes), so a server's own geosite:/geoip: rules load
//     from the cut files (TestAsDeliveredKeepsTheServersOwnCodes) — as long
//     as the profile reads that file too: a file only the server reads is
//     not planned or downloaded (Profile.GeoFiles), and Xray then refuses
//     the server's rule.
//  2. At connect: plain tnlXrayPrepare (NOT tnlXrayPrepareRouted), then
//     tnlXrayStart with asset_dir = the geo directory when it holds files;
//     "direct_cidrs" of tnlHappRoutingProfile (the profile's single IPv4
//     DirectIp addresses as /32, "tun_cidr" never overlapped; see
//     DirectCIDRs) → NEIPv4Settings.excludedRoutes. Never log them;
//     "direct_cidrs_skipped" and the counts in "log" are safe.
//
// What the user gets less than with the merge (Apply, below): the profile's
// site and IP lists, its block list, its DNS servers and its FakeDNS flag do
// not route anything; the server's own routing decides, and only DirectIp's
// literal addresses bypass the tunnel (outside Xray). The merge stays, behind
// a Debug toggle (default off): steps 1–4 below with tnlXrayPrepareRouted.
//
// # Calling sequence with the merge (Debug, not the default)
//
// All three exports take and return JSON (C strings the caller frees); an
// error is a field, never a crash. Outputs carry the profile's URLs and
// entries where Swift needs them: never log those; "summary", "log",
// "notes", file names and codes are safe to log. Swift keeps two strings per
// subscription: the profile ("profile") and the geo state ("state"), plus the
// last "geo" object (or calls SyncGeo again before connecting).
//
//  1. After every subscription fetch that gave a usable body:
//     tnlHappRoutingProfile({"fetched": true, "header": <routing header or
//     "">, "from_spare": <answer from the spare address>, "previous": <stored
//     profile or "">, "bodies": [<body>], "subscription_url": <url, hashed
//     into the id only>, "dir": <asset_dir>, "state": <stored state or "">,
//     "now_ms": <unix ms>, "tun_cidr": <the TUN's IPv4 network, default
//     "172.19.0.0/30">, "direct_include_cidrs": <false: Happ's single
//     addresses; true adds IPv4 CIDRs of /8 or longer>}). The answer also
//     has "direct_cidrs" and "direct_cidrs_skipped" (both calls, fetched or
//     not; see the default sequence above).
//     Store "profile" ("" = delete the stored one). Log "log". "id" marks a
//     refusal (below). For each entry of "files" with "plan": "download",
//     download "url" (https only; redirects must stay https; 64 MiB cap; a
//     few minutes' deadline; on the physical network, before the VPN) into a
//     temporary file and move it, complete, to <dir>/<"download"> (e.g.
//     geosite.dat.download). Never log the URL or the host.
//     With no fetch (a reconnect, a periodic refresh), the same call with
//     "fetched": false re-plans the stored profile.
//  2. After the downloads (and before every connect, which is cheap when
//     nothing changed): tnlHappRoutingSyncGeo({"dir", "profile", "bodies",
//     "state", "now_ms", "downloaded": [<files whose download finished, e.g.
//     "geosite.dat">]}). Store "state". Keep "geo" for step 3. Log
//     "downloads" (detail), "missing" and "notes". The files Xray loads
//     (geoip.dat, geosite.dat in dir) are now the cut (UseChunkFiles) or the
//     whole original; writes go through temporary files and renames, so a
//     running Xray never sees half a file. Not from two processes at once.
//     A connect may wait (Android: up to 20 s) when "wait_for" of step 1 is
//     not empty and a download is under way; then it goes on with what is on
//     disk: entries whose file or code is missing are left out, not the
//     profile.
//  3. At connect, instead of tnlXrayPrepare: tnlXrayPrepareRouted(body,
//     index, optionsJSON, {"profile", "geo", "subscription_url", "ipv6":
//     false, "fake_pool_size": <0 for Happ's>}) — or tnlXrayPrepare itself
//     when the user switched routing off or the profile is marked refused.
//     The answer is tnlXrayPrepare's ("error", "count", "index", "remarks",
//     "config") plus "routing": {"applied", "reason", "summary", "id",
//     "dropped_files", "dropped_codes", "still_missing",
//     "still_missing_codes", "fake_dns_wanted" (the profile's flag),
//     "fake_dns_from_config" (the server's config has its own "fakedns"
//     dns server, which keeps FakeDNS on whatever the profile says),
//     "fake_dns_applied", "fake_dns_ignored" (always false; kept for older
//     decoders)}, and, from Prepare, "fake_pool" when it capped the fakedns
//     pools ({"was", "now", "written", "ipv6_dropped"}). When the
//     profile could not be applied, "config" is exactly tnlXrayPrepare's and
//     "reason" says why. With FakeDNS applied, the config has Happ's
//     top-level "fakedns" pool, its "fakedns" server first in dns.servers,
//     its sniffing on the tun and UseIP on a direct freedom with settings;
//     it needs nothing else from Swift.
//  4. tnlXrayStart(config, {"asset_dir": dir, …}). If it answers -1 (config
//     refused) with routing.applied true, mark routing.id refused, and start
//     again with tnlXrayPrepare's config; skip the profile while its id is
//     marked (a new profile has a new id).
//
// Nothing here resolves a name or opens a socket: it rewrites config JSON and
// reads and writes files in the directory it is given.
package happrouting
