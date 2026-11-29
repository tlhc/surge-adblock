# surge-adblock

Surge ad-blocking DOMAIN-SET, with exclusions for Google and Tencent Safe Browsing service domains.

```ini
DOMAIN-SET,https://raw.githubusercontent.com/tlhc/surge-adblock/main/out/block.list,REJECT,pre-matching,extended-matching,update-interval=86400
```

The update interval is 86400 seconds. Put this line in `[Rule]` before general forwarding rules and `FINAL`.

| File | Role |
|------|------|
| `out/block.list` | Bare hosts match exactly; leading-dot hosts also match subdomains |

Contents: anti-AD + HaGeZi Normal + HaGeZi Pop-Up Ads + [geekdada Tracking Protection](https://github.com/geekdada/surge-list) + [1Hosts Lite](https://github.com/badmojr/1Hosts), deduplicated and suffix-folded. HaGeZi's wildcard-domain feeds and 1Hosts Lite's `||host^` rules retain suffix matching. 1Hosts Lite lines other than `||host^` are ignored. Exact DOMAIN-SET entries retain exact matching, following the [Surge format](https://manual.nssurge.com/rules/domain.html). Public suffixes are dropped before suffix folding.

The same file keeps the suffix entries `.ahdohpiechei.com`, `.mcdn.bilivideo.cn`, `.mcdn.bilivideo.com`, `.szbdyd.com`, and `.mountaintoys.cn`. It also keeps exact hostnames published in the `ali-bj-pcdn-<number>.biliapi.net` and `hw-sh-pcdn-<number>.biliapi.net` groups. An exact line matches only that hostname. This does not cover every name matched by `*pcdn*.biliapi.net`, and `biliapi.net` is not added.

`safebrowsing.googleapis.com` and `safebrowsing.urlsec.qq.com`, their subdomains, and suffix rules covering them are excluded before folding. Named functional-service hosts are removed before folding. Those exact names include functional JD image and API hosts, Amap init and geocode hosts, Instagram Graph hosts, two YouTube edge hosts, X syndication and widget hosts, Weibo image and widget hosts, ByteDance SDK hosts used by Doubao IME (settings, TTNet TNC, HTTPDNS, device registration, AppLog, APM, and verify), the player license endpoints `license.vod2.myqcloud.com` and `vpp-license-proxy.aliyuncs.com`, and payment, authentication, anti-fraud, certificate, and CDN hosts such as `switch.cup.com.cn`, `interface.bilibili.com`, `wixstatic.com`, `crl.microsoft.com`, and `checkip.amazonaws.com`. Subdomains of `wxs.qq.com`, `wxsnsdy.video.qq.com`, `wxsnsdy.tc.qq.com`, and `kwai.com` are removed with them. Under `kwai.com`, `h5-ad-intl.kwai.com`, `gdfp.kwai.com`, `og-rta.kwai.com`, `kwaiedm.kwai.com`, `k-ad.region.kwai.com`, and names containing `incentive` stay. More-specific hosts under the other names stay. Short-root exclusions are removed before suffix folding, so child hosts of those roots stay. They include `pay.com`, `update.com`, `tracker.com`, and `track.net`.

After folding, hosts whose domain returns NXDOMAIN on both Cloudflare and AliDNS DoH, and ad hosts on foreign country-code or IDN TLDs or random-looking names, are omitted using the cached lists `data/dead.txt` and `data/junk.txt`. IDN names whose decoded labels contain CJK Unified Ideographs are not omitted as junk. A name that resolves on either resolver is removed from `data/dead.txt` on the next refresh. First-party tracker subdomains that CNAME to a dedicated tracking vendor on non-US country-code-TLD sites outside the Tranco top million, excluding CN and nearby regions (`data/cloak.txt`), are omitted the same way. Generic IDN TLDs are not treated as country-code TLDs. A suffix rule that would cover a tracking-protection, EasyPrivacy, or threat-intel host is not omitted as junk. Known ad parents (`doubleclick.*`, `adservice.google.*`, `an.yandex.ru`, `ads.yandex.ru`, `advertising.yandex.ru`, `adv.yandex.ru`, `direct.yandex.ru`, `clck.yandex.ru`, `tiktokv.eu`, `tiktokw.eu`, `chinaliftoff-creatives.io`) are not omitted as junk. `prune.py` refreshes the caches weekly (a failed refresh keeps the cache and reports a warning; SERVFAIL and other resolver failures count as errors). Local pins and named ad hosts are never omitted, and tracker-named, tracking-protection, EasyPrivacy and threat-intel hosts are not omitted as junk.

Generate with `python3 merge.py`. `python3 merge.py --fetch-only` downloads sources and does not write output. `--allow-shrink` (or `ALLOW_SHRINK=1`) writes `out/block.list` when the new entry count is more than 10% below the current file. Validate with `python3 -W error -m unittest discover -s tests -v`. Tests use downloaded files in `sources/`. Each source updates independently. Failed downloads, responses with no valid rules, and downloads with more than 30% fewer parsed entries than the cached snapshot retain the previous valid source; updates continue with the next source. A cached fallback is reported with a `::warning::` annotation and in the GitHub Actions step summary. If a source has neither a valid download nor a valid cached file, generation stops before changing outputs. A source header older than 30 days (`Last modified`, `UPDATED`, or an ISO date) is reported on stderr and in the GitHub Actions step summary and does not stop generation. Broader DNS coverage still requires application-level checks for false positives.

GitHub Actions refreshes all sources daily at 16:00 UTC (00:00 UTC+8), validates the merge, and publishes updated outputs and source snapshots for subsequent fallback. Manual runs use `workflow_dispatch`. A push that changes `merge.py` or `prune.py` on `main` runs the same update.

Encrypted DNS and HTTPDNS blocking is generated separately as `out/dns-block-ruleset.list` from [HaGeZi encrypted DNS domains](https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/doh-onlydomains.txt), [HaGeZi DoH IPv4](https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/ips/doh.txt), and [BM7 BlockHttpDNS](https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/BlockHttpDNS/BlockHttpDNS.list). The same daily workflow updates these sources, retains valid cached downloads on failure, and publishes the deduplicated RULE-SET. IPv4 addresses become `/32` rules; BM7 domain matching scope, IPv4 networks, and IPv6 networks are preserved, and exact domains covered by an identical suffix rule are omitted. IP rules block all ports at the listed destinations.

After publishing, subscribe before general forwarding rules. With `encrypted-dns-follow-outbound-mode=true`, route Surge-generated encrypted DNS first using your existing DNS outbound policy (`Proxy` below):

```ini
OR,((PROTOCOL,DOH),(PROTOCOL,DOH3),(PROTOCOL,DOT),(PROTOCOL,DOQ)),Proxy
RULE-SET,https://raw.githubusercontent.com/tlhc/surge-adblock/main/out/dns-block-ruleset.list,REJECT,no-resolve,update-interval=86400
```

Keep this subscription free of `pre-matching`, which would run before the protocol exception. The advertising DOMAIN-SET remains separate so its DNS-stage rejection does not intercept Surge's own encrypted resolvers. Endpoint lists cover listed services; private or unlisted encrypted DNS endpoints require additional controls.

## UU Remote rules

`out/uu_remote.list` contains UU Remote and NetEase domain rules plus exact IPv4 `/32` rules from `TLHC.conf` and observed `UURemoteServer` connections. Comments distinguish configured endpoints, the unverified configured candidate, and observed HTTPS endpoints. IP entries cover all ports at each address.

```ini
RULE-SET,https://raw.githubusercontent.com/tlhc/surge-adblock/main/out/uu_remote.list,DIRECT,no-resolve,extended-matching
```

After publishing, place the subscription after higher-priority STUN rejection and domain-blocking rules, before general proxy, ASN, and GEOIP rules. `no-resolve` prevents IP entries from triggering DNS during rule matching; domain rules still match without a lookup. DIRECT resolves the hostname when connecting. This is a manually maintained list; the daily generator leaves it unchanged.

## Modules

`modules/Amap.sgmodule` removes Amap splash and in-app ads. Requires MITM; reinstall Amap after enabling.

`modules/Xiaohongshu.sgmodule` removes Xiaohongshu splash, home-feed, search, and note-detail ads. Requires MITM; reinstall Xiaohongshu after enabling.

```
https://raw.githubusercontent.com/tlhc/surge-adblock/main/modules/Amap.sgmodule
https://raw.githubusercontent.com/tlhc/surge-adblock/main/modules/Xiaohongshu.sgmodule
```
