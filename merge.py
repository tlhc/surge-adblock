#!/usr/bin/env python3
"""
Surge DOMAIN-SET merge.

Merge domain sources, preserve exact matches, exclude protected services,
then suffix-fold -> out/block.list.

Also writes out/dns-block-ruleset.list (encrypted DNS and HTTPDNS endpoints).
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import os
import re
import ssl
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

import prune

ROOT = Path(__file__).resolve().parent
SOURCES = ROOT / "sources"
OUT = ROOT / "out"
PRUNE_DIR = ROOT / "data"
SGT = dt.timezone(dt.timedelta(hours=8), name="SGT")

# ---------------------------------------------------------------------------
# Upstream catalog
# ---------------------------------------------------------------------------
SOURCES_META = {
    "anti_ad": {
        "url": "https://anti-ad.net/surge2.txt",
        "file": "anti_ad_surge2.txt",
        "kind": "domainset",
        "label": "anti-AD surge2",
    },
    "hagezi_normal": {
        # try primary then fallbacks
        "urls": [
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi-onlydomains.txt",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@main/wildcard/multi-onlydomains.txt",
        ],
        "file": "hagezi_normal_onlydomains.txt",
        "kind": "plain_hosts",  # bare host, no leading dot; NO *.wildcard
        "label": "HaGeZi Normal onlydomains",
    },
    "hagezi_popupads": {
        "urls": [
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/popupads-onlydomains.txt",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@main/wildcard/popupads-onlydomains.txt",
        ],
        "file": "hagezi_popupads_onlydomains.txt",
        "kind": "plain_hosts",
        "label": "HaGeZi Pop-Up Ads",
    },
    "tracking_protection": {
        "url": "https://cdn.jsdelivr.net/gh/geekdada/surge-list/domain-set/tracking-protection-filter.txt",
        "file": "geekdada_tracking_protection_filter.txt",
        "kind": "domainset",
        "label": "geekdada Tracking Protection",
    },
    "onehosts_lite": {
        "url": "https://raw.githubusercontent.com/badmojr/1Hosts/master/Lite/adblock.txt",
        "file": "onehosts_lite_adblock.txt",
        "kind": "adblock",
        "label": "1Hosts Lite",
    },
    "doh_domains": {
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/doh-onlydomains.txt",
        "file": "hagezi_doh_domains.txt",
        "kind": "plain_hosts",
        "label": "HaGeZi encrypted DNS domains",
    },
    "doh_ipv4": {
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/ips/doh.txt",
        "file": "hagezi_doh_ipv4.txt",
        "kind": "ipv4",
        "label": "HaGeZi DoH IPv4",
    },
    "httpdns": {
        "url": "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/BlockHttpDNS/BlockHttpDNS.list",
        "file": "bm7_httpdns.list",
        "kind": "httpdns",
        "label": "BM7 BlockHttpDNS",
    },
}

UA = "surge-adblock-merge/1.0 (+https://local; merge+dedupe)"

# Reject a download with fewer than this fraction of the cached parsed entries.
SOURCE_SHRINK_RATIO = 0.70
# Do not replace out/block.list when the new count falls below this fraction.
BLOCK_SHRINK_RATIO = 0.90

def _ssl_ctx() -> ssl.SSLContext:
    return ssl.create_default_context()


def download(url: str, dest: Path, timeout: int = 90) -> Tuple[bool, int, str]:
    """Download URL → dest. Returns (ok, http_code_or_0, note). HTTP 200 only kept."""
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ssl_ctx()) as resp:
            code = getattr(resp, "status", None) or resp.getcode()
            raw = resp.read()
            if code != 200:
                return False, int(code), f"HTTP {code}"
            dest.write_bytes(raw)
            return True, 200, f"{len(raw)} bytes"
    except urllib.error.HTTPError as e:
        return False, int(e.code), f"HTTPError {e.code}"
    except Exception as e:  # noqa: BLE001
        return False, 0, f"{type(e).__name__}: {e}"


def _count_entries(path: Path, kind: str) -> int:
    if kind in ("ipv4", "httpdns"):
        return len(ParseDnsRules(path, kind))
    return len(parse_hosts(path, kind))


def SourceIsValid(path: Path, kind: str) -> bool:
    try:
        return _count_entries(path, kind) > 0
    except (OSError, ValueError):
        return False


def emit_warning(message: str) -> None:
    """GitHub Actions warning annotation, also appended to $GITHUB_STEP_SUMMARY."""
    line = f"::warning::{message}"
    print(line, file=sys.stderr)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(line + "\n\n")


def fetch_all() -> Dict[str, dict]:
    SOURCES.mkdir(parents=True, exist_ok=True)
    status: Dict[str, dict] = {}
    for key, meta in SOURCES_META.items():
        dest = SOURCES / meta["file"]
        urls = meta.get("urls") or [meta["url"]]
        ok = False
        last_note = ""
        last_code = 0
        used = ""
        for u in urls:
            with tempfile.TemporaryDirectory(prefix=".fetch-", dir=SOURCES) as directory:
                candidatePath = Path(directory) / meta["file"]
                ok, last_code, last_note = download(u, candidatePath)
                if ok and not SourceIsValid(candidatePath, meta["kind"]):
                    ok, last_note = False, "no valid rules"
                if ok and dest.is_file() and SourceIsValid(dest, meta["kind"]):
                    old_count = _count_entries(dest, meta["kind"])
                    new_count = _count_entries(candidatePath, meta["kind"])
                    if old_count and new_count < old_count * SOURCE_SHRINK_RATIO:
                        ok = False
                        dropped = round((1 - SOURCE_SHRINK_RATIO) * 100)
                        last_note = (
                            f"parsed entries fell from {old_count} to {new_count} "
                            f"(more than {dropped}% fewer)"
                        )
                if ok:
                    try:
                        candidatePath.replace(dest)
                    except OSError as error:
                        ok, last_note = False, str(error)
            used = u
            print(f"  [{'OK' if ok else 'SKIP'}] {key}: HTTP {last_code} — {last_note} ← {u}")
            if ok:
                break
        if not ok and SourceIsValid(dest, meta["kind"]):
            ok = True
            last_note = f"using previous source after update failure: {last_note}"
            print(f"  [CACHED] {key}: {last_note}")
            emit_warning(f"{meta['label']} kept cached snapshot: {last_note}")
        status[key] = {
            "ok": ok,
            "code": last_code,
            "note": last_note,
            "url": used,
            "path": dest if ok else None,
            "label": meta["label"],
            "kind": meta["kind"],
        }
    return status


# ---------------------------------------------------------------------------
# Source freshness. A stale header warns; it does not stop generation.
# ---------------------------------------------------------------------------
STALE_SOURCE_DAYS = 30
_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}
_FRESHNESS_RE = re.compile(r"(?:last modified|updated)\s*[:=]\s*(.+)", re.IGNORECASE)


def _safe_date(year: int, month: int, day: int) -> Optional[dt.date]:
    try:
        return dt.date(year, month, day)
    except ValueError:
        return None


def _parse_header_date(text: str) -> Optional[dt.date]:
    """Date from an ISO value, a `DD Mon YYYY` value, or a compact YYYYMMDD timestamp."""
    match = re.search(r"(\d{4})-(\d{2})-(\d{2})", text)
    if match:
        return _safe_date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
    match = re.search(r"(\d{1,2}) ([A-Za-z]{3}) (\d{4})", text)
    if match:
        month = _MONTHS.get(match.group(2).lower())
        if month:
            return _safe_date(int(match.group(3)), month, int(match.group(1)))
    match = re.search(r"(?<!\d)(\d{4})(\d{2})(\d{2})(?:\d{6})?(?!\d)", text)
    if match:
        return _safe_date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
    return None


def source_header_date(path: Path) -> Optional[dt.date]:
    """Date from a Last modified, UPDATED, or ISO date header, if the file has one."""
    header: List[str] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for index, line in enumerate(handle):
                if index >= 40:
                    break
                text = line.strip()
                if not text:
                    continue
                if text[0] not in "#!":
                    break
                header.append(text)
    except OSError:
        return None
    for line in header:
        match = _FRESHNESS_RE.search(line)
        if match:
            found = _parse_header_date(match.group(1))
            if found:
                return found
    for line in header:
        found = _parse_header_date(line)
        if found:
            return found
    return None


def warn_stale_sources(status: Dict[str, dict], today: Optional[dt.date] = None) -> List[str]:
    """Warn on stderr and $GITHUB_STEP_SUMMARY when a used source is more than 30 days old."""
    today = today or dt.datetime.now(SGT).date()
    notes: List[str] = []
    for key, st in status.items():
        path = st.get("path")
        if not path:
            continue
        updated = source_header_date(Path(path))
        if updated is None:
            continue
        age = (today - updated).days
        if age > STALE_SOURCE_DAYS:
            label = st.get("label") or key
            notes.append(f"::warning::{label} is {age} days old ({updated.isoformat()})")
    for note in notes:
        print(note, file=sys.stderr)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if notes and summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write("\n".join(notes) + "\n\n")
    return notes


# ---------------------------------------------------------------------------
# Normalization: lowercase, leading dot for suffix rules
# ---------------------------------------------------------------------------
COMMENT_RE = re.compile(r"^\s*(#|!|//)")
# DOMAIN-SUFFIX,host  / DOMAIN,host  / DOMAIN-KEYWORD,... / URL-REGEX,... / IP-CIDR,...
RULE_RE = re.compile(
    r"^(?P<typ>DOMAIN(?:-SUFFIX|-KEYWORD|-SET)?|URL-REGEX|IP-CIDR6?|USER-AGENT|PROCESS-NAME)"
    r"\s*,\s*(?P<body>[^,;#\s]+)",
    re.IGNORECASE,
)
# AdGuard / ABP: ||host^ only. Modifiers ($script, $domain=, $badfilter) and /path
# rules are rejected. Underscores are not hostname characters (_domainkey).
ADG_RE = re.compile(r"^\|\|([a-z0-9.-]+)\^$", re.IGNORECASE)
# bare host or .host or *.host
HOST_RE = re.compile(r"^(?:\*\.)?\.?([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)\.?$", re.IGNORECASE)

SKIP_TYPES = {
    "DOMAIN-KEYWORD",
    "URL-REGEX",
    "IP-CIDR",
    "IP-CIDR6",
    "USER-AGENT",
    "PROCESS-NAME",
}


# LDH label: no leading or trailing hyphen, 1–63 characters. No underscore.
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def is_valid_host(h: str) -> bool:
    """RFC 1123 hostname: dotted LDH labels and a non-numeric TLD."""
    if not h or len(h) > 253:
        return False
    h = h.lower()
    if "." not in h or h.startswith(".") or h.endswith("."):
        return False
    if any(ch in h for ch in "* /_"):
        return False
    labels = h.split(".")
    if any(_LABEL_RE.fullmatch(lab) is None for lab in labels):
        return False
    if labels[-1].isdigit():
        return False
    return True


def line_to_host(line: str, kind: str) -> Optional[str]:
    """Extract a DOMAIN-SET entry while preserving its matching scope."""
    s = line.strip()
    if not s or COMMENT_RE.match(s):
        return None
    # strip inline comments for some lists
    if "#" in s and not s.startswith("||"):
        # keep DOMAIN-*,host #comment
        if not re.match(r"^(DOMAIN|IP-|URL-|USER-|PROCESS)", s, re.I):
            s = s.split("#", 1)[0].strip()
            if not s:
                return None

    # AdGuard ||host^ . Other lines in an adblock source are not hosts.
    m = ADG_RE.match(s)
    if m:
        h = m.group(1).lower().rstrip(".")
        return f".{h}" if is_valid_host(h) else None
    if kind == "adblock":
        return None

    # Surge/Clash typed rule
    m = RULE_RE.match(s)
    if m:
        typ = m.group("typ").upper()
        body = m.group("body").strip()
        if typ in SKIP_TYPES or typ == "DOMAIN-SET":
            return None
        if typ in ("DOMAIN-SUFFIX", "DOMAIN"):
            h = body.lower().rstrip(".")
            if h.startswith("*."):
                h = h[2:]
            h = h.lstrip(".")
            prefix = "." if typ == "DOMAIN-SUFFIX" else ""
            return prefix + h if is_valid_host(h) else None
        return None

    # HaGeZi onlydomains: reject wildcard *.host explicitly
    if kind == "plain_hosts":
        if s.startswith("*.") or s.startswith("*"):
            return None
        h = s.lower().lstrip(".").rstrip(".")
        return f".{h}" if is_valid_host(h) else None

    hm = HOST_RE.match(s)
    if hm:
        h = hm.group(1).lower().rstrip(".")
        prefix = "." if s.startswith((".", "*.")) else ""
        return prefix + h if is_valid_host(h) else None
    return None


def parse_hosts(path: Path, kind: str) -> Set[str]:
    hosts: Set[str] = set()
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            h = line_to_host(line, kind)
            if h:
                hosts.add(h)
    return hosts


def ParseDnsRules(path: Path, kind: str) -> List[str]:
    rules = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or COMMENT_RE.match(line):
            continue
        if kind == "ipv4":
            rules.add(f"IP-CIDR,{ipaddress.IPv4Address(line)}/32,no-resolve")
            continue
        fields = line.split(",")
        if len(fields) < 2:
            raise ValueError(f"Invalid DNS rule: {line}")
        ruleType, value = fields[:2]
        if ruleType in ("DOMAIN", "DOMAIN-SUFFIX") and len(fields) == 2:
            if not HOST_RE.fullmatch(value) or not is_valid_host(value):
                raise ValueError(f"Invalid DNS domain: {value}")
            rules.add(f"{ruleType},{value.lower()}")
        elif ruleType in ("IP-CIDR", "IP-CIDR6") and fields[2:] in ([], ["no-resolve"]):
            network = ipaddress.ip_network(value)
            if network.version != (4 if ruleType == "IP-CIDR" else 6):
                raise ValueError(f"Invalid IP family: {line}")
            rules.add(f"{ruleType},{network},no-resolve")
        else:
            raise ValueError(f"Unsupported DNS rule: {line}")
    return sorted(rules)


# ---------------------------------------------------------------------------
# Suffix folding: if example.com present, drop ads.example.com
# ---------------------------------------------------------------------------
def fold_suffixes(hosts: Iterable[str]) -> Set[str]:
    """Remove entries covered by a suffix rule; exact parents cover no children."""
    entries = set(hosts)
    kept_set: Set[str] = set()
    for h in entries:
        parts = h.lstrip(".").split(".")
        for i in range(len(parts) - 1):
            parent = "." + ".".join(parts[i:])
            if parent != h and parent in entries:
                break
        else:
            kept_set.add(h)
    return kept_set


# Bare 2-label names whose only label is a generic ad/tracker word.
# A leading-dot DOMAIN-SET line would block every subdomain of that name.
# Exact members only — do not drop longer hosts that merely contain these words.
# Removed before suffix folding, so child hosts of a denied root stay.
SHORT_ROOT_DENY = frozenset(
    {
        "ad.com",
        "ad.global",
        "ad.guru",
        "ad.net",
        "ad.page",
        "ads.bid",
        "ads.cc",
        "ads.com",
        "analytics.blue",
        "analytics.com",
        "analytics.vg",
        "metrics.li",
        "pay.com",
        "stat.ovh",
        "stat.re",
        "stat.social",
        "stats.de",
        "stats.fr",
        "stats.lt",
        "stats.st",
        "track.net",
        "tracker.com",
        "update.com",
    }
)


def drop_short_roots(hosts: Set[str]) -> Tuple[Set[str], Set[str]]:
    """Return (kept, removed) for hosts listed in SHORT_ROOT_DENY."""
    removed = {h for h in hosts if h.lstrip(".") in SHORT_ROOT_DENY}
    return hosts - removed, removed


def to_domainset_lines(hosts: Set[str]) -> List[str]:
    return sorted(hosts)


PROTECTED_HOSTS = frozenset({"safebrowsing.googleapis.com", "safebrowsing.urlsec.qq.com"})

# Functional services whose own suffix rule is over-broad.
# Exact names only, removed before suffix folding, so more-specific hosts stay.
# Covering parents (qq.com, googleapis.com, jd.com, and similar) are not removed.
# JD image/API, Amap init, Instagram Graph, YouTube edges, X embeds, and Weibo
# image/widget names have no source child, so exact deny uncovers nothing.
SERVICE_EXACT_DENY = frozenset(
    {
        "ac.dun.163.com",
        "ac.dun.163yun.com",
        "adapty.io",
        "aedns.weixin.qq.com",
        "agoralab.co",
        "amdc.alipay.com",
        "amdc.m.taobao.com",
        "amdcopen.m.taobao.com",
        "api.iqiyi.com",
        "apiinit.amap.com",
        "apikey.map.qq.com",
        "apsrgeo.amap.com",
        "bilibili.cn",
        "chat1.jd.com",
        "checkip.amazonaws.com",
        "clientservices.googleapis.com",
        "cloudauth.aliyuncs.com",
        "crl.microsoft.com",
        "dp.im.weibo.cn",
        "game.bilibili.com",
        "gia.jd.com",
        "graph-fallback.instagram.com",
        "graph.instagram.com",
        "gw.im.weibo.cn",
        "gw1.im.weibo.cn",
        "gvt2.com",
        "hybrid.miniapp.taobao.com",
        "img-x.jd.com",
        "img2.360buyimg.com",
        "interface.bilibili.com",
        "ios.nccp.netflix.com",
        "ir-sdk.dun.163.com",
        "ir-sdk.dun.163yun.com",
        "janapi.jd.com",
        "ju.taobao.com",
        "kepler.jd.com",
        "license.vod2.myqcloud.com",
        "mapi.m.jd.com",
        "msync-im1-vip6-std.easemob.com",
        "nexus.officeapps.live.com",
        "nexusrules.officeapps.live.com",
        "nsp-appgallery-cmsimg3az-drcn.obs.cn-north-2.myhuaweicloud.com",
        "obs.cn-east-3.myhuaweicloud.com",
        "obs.cn-north-1.myhuaweicloud.com",
        "obs.cn-north-2.myhuaweicloud.com",
        "obs.cn-north-4.myhuaweicloud.com",
        "obs.cn-south-1.myhuaweicloud.com",
        "ocsp.godaddy.com",
        "onepass.geetest.com",
        "policy.jd.com",
        "presence.teams.live.com",
        "push.mcp.weibo.cn",
        "r2.sn-gxuo03g-3c2l.googlevideo.com",
        "r5.sn-q4flrner.googlevideo.com",
        "search.video.iqiyi.com",
        "seccliprod.alipay.com",
        "security.bilibili.com",
        "simg.sinajs.cn",
        "static-alias-1.360buyimg.com",
        "swift.com",
        "switch.cup.com.cn",
        "syndication.twitter.com",
        "syndication.x.com",
        "szlong.weixin.qq.com",
        "tbs.imtt.qq.com",
        "vpp-license-proxy.aliyuncs.com",
        "widget.weibo.com",
        "widgets.twimg.com",
        "wixstatic.com",
        "youtubei.youtube.com",
    }
)

# ByteDance SDK hosts used by Doubao IME: settings, TTNet TNC and HTTPDNS,
# device registration and AppLog, APM, and verify. Speech and text organize
# need a device_id and settings (ASR app_key) first. Exact names only;
# ad and Pangle hosts stay blocked.
BYTEDANCE_SDK_EXACT_DENY = frozenset(
    {
        "abtest-ch.snssdk.com",
        "applog.snssdk.com",
        "applog.zijieapi.com",
        "dig.bdurl.net",
        "dig.zjurl.cn",
        "feedback-c.zijieapi.com",
        "ib.snssdk.com",
        "is.snssdk.com",
        "log-hl.snssdk.com",
        "log-klink.zijieapi.com",
        "log-lf.snssdk.com",
        "log-lq.snssdk.com",
        "log.snssdk.com",
        "log.zijieapi.com",
        "log5-applog-hl.zijieapi.com",
        "log5-applog-lf.zijieapi.com",
        "mon.snssdk.com",
        "mon.toutiao.com",
        "mon.zijieapi.com",
        "monsetting.toutiao.com",
        "pc-mon.zijieapi.com",
        "rtlog.zijieapi.com",
        "scc.bytedance.com",
        "settings.ttwebview.com",
        "timon.zijieapi.com",
        "tnc0-aliec2.zijieapi.com",
        "tnc0-alisc1.zijieapi.com",
        "tnc0-bjlgy.zijieapi.com",
        "tnc3-aliec2.bytedance.com",
        "tnc3-aliec2.snssdk.com",
        "tnc3-alisc1.bytedance.com",
        "tnc3-bjlgy.bytedance.com",
        "tnc3-aliec2.zijieapi.com",
        "tnc3-alisc1.snssdk.com",
        "tnc3-alisc1.zijieapi.com",
        "tnc3-bjlgy.snssdk.com",
        "tnc3-bjlgy.zijieapi.com",
        "vcs.zijieapi.com",
    }
)
SERVICE_EXACT_DENY = SERVICE_EXACT_DENY | BYTEDANCE_SDK_EXACT_DENY

# Suffix and every subdomain. wxsnsad.tc.qq.com is not under the Moments names.
# kwai.com ad hosts in KWAI_AD_HOSTS, and kwai.com names containing "incentive", stay blocked.
SERVICE_TREE_DENY = frozenset(
    {
        "kwai.com",
        "wxs.qq.com",
        "wxsnsdy.tc.qq.com",
        "wxsnsdy.video.qq.com",
    }
)

# Ad hosts kept when kwai.com is tree-denied.
KWAI_AD_HOSTS = frozenset(
    {
        "gdfp.kwai.com",
        "h5-ad-intl.kwai.com",
        "k-ad.region.kwai.com",
        "kwaiedm.kwai.com",
        "og-rta.kwai.com",
    }
)


def kwai_ad_kept(host: str) -> bool:
    """True for a Kwai ad host that stays blocked under the kwai.com tree deny."""
    bare = host.lstrip(".")
    if not bare.endswith(".kwai.com"):
        return False
    if "incentive" in bare:
        return True
    return bare in KWAI_AD_HOSTS or any(bare.endswith("." + name) for name in KWAI_AD_HOSTS)


def service_excluded(host: str) -> bool:
    """True for a functional-service suffix/apex or a denied subdomain."""
    bare = host.lstrip(".")
    if kwai_ad_kept(bare):
        return False
    if bare in SERVICE_EXACT_DENY or bare in SERVICE_TREE_DENY:
        return True
    return any(bare.endswith("." + name) for name in SERVICE_TREE_DENY)


def drop_service_hosts(hosts: Set[str]) -> Tuple[Set[str], Set[str]]:
    """Return (kept, removed) for SERVICE_EXACT_DENY and SERVICE_TREE_DENY."""
    removed = {h for h in hosts if service_excluded(h)}
    return hosts - removed, removed


# DOMAIN-SUFFIX,host is stored as .host: the name and its subdomains.
# These entries are merged on every run so a source refresh cannot drop them.
# *pcdn*.biliapi.net cannot be represented as a DOMAIN-SET line and is not added.
LOCAL_SUFFIX_HOSTS = frozenset(
    {
        ".ahdohpiechei.com",
        ".mcdn.bilivideo.cn",
        ".mcdn.bilivideo.com",
        ".szbdyd.com",
        ".mountaintoys.cn",
    }
)

# Exact hostnames only. pcdn is inside the left label, so these are not a
# pcdn.biliapi.net suffix, and unlisted numbers are not covered.
LOCAL_EXACT_HOSTS = frozenset(
    {
        "ali-bj-pcdn-08.biliapi.net",
        "ali-bj-pcdn-11.biliapi.net",
        "ali-bj-pcdn-12.biliapi.net",
        "ali-bj-pcdn-16.biliapi.net",
        "ali-bj-pcdn-19.biliapi.net",
        "ali-bj-pcdn-24.biliapi.net",
        "ali-bj-pcdn-25.biliapi.net",
        "ali-bj-pcdn-28.biliapi.net",
        "ali-bj-pcdn-37.biliapi.net",
        "ali-bj-pcdn-68.biliapi.net",
        "hw-sh-pcdn-06.biliapi.net",
        "hw-sh-pcdn-08.biliapi.net",
        "hw-sh-pcdn-10.biliapi.net",
        "hw-sh-pcdn-12.biliapi.net",
        "hw-sh-pcdn-14.biliapi.net",
        "hw-sh-pcdn-15.biliapi.net",
        "hw-sh-pcdn-18.biliapi.net",
        "hw-sh-pcdn-19.biliapi.net",
        "hw-sh-pcdn-26.biliapi.net",
        "hw-sh-pcdn-29.biliapi.net",
        "hw-sh-pcdn-37.biliapi.net",
        "hw-sh-pcdn-96.biliapi.net",
        "hw-sh-pcdn-107.biliapi.net",
        "hw-sh-pcdn-112.biliapi.net",
    }
)

def _without_generated(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.startswith("# Generated:")) + "\n"


def write_list(path: Path, lines: List[str], header: List[str]) -> int:
    """Write a list file. Skip the rewrite when only a `# Generated:` line changed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    body = "\n".join([*header, *lines]) + "\n"
    if path.is_file() and _without_generated(path.read_text(encoding="utf-8")) == _without_generated(body):
        return len(lines)
    path.write_text(body, encoding="utf-8")
    return len(lines)


def domainset_entry_count(path: Path) -> Optional[int]:
    if not path.is_file():
        return None
    return sum(
        1
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line and not line.startswith("#")
    )


def block_shrink_error(path: Path, new_count: int, allow: bool) -> Optional[str]:
    """Error text when new_count is more than 10% below an existing block list."""
    if allow:
        return None
    old = domainset_entry_count(path)
    if old is None or not old or new_count >= old * BLOCK_SHRINK_RATIO:
        return None
    dropped = round((1 - BLOCK_SHRINK_RATIO) * 100)
    return (
        f"out/block.list would shrink from {old} to {new_count} entries "
        f"(more than {dropped}% fewer). Pass --allow-shrink to write it."
    )


def dns_ruleset(domains: Iterable[str], extra: Iterable[str]) -> List[str]:
    """Deduplicated RULE-SET lines. An exact DOMAIN covered by the same suffix is omitted."""
    rules = {f"DOMAIN-SUFFIX,{host.lstrip('.')}" for host in domains}
    rules.update(extra)
    return sorted(
        rule
        for rule in rules
        if not (rule.startswith("DOMAIN,") and f"DOMAIN-SUFFIX,{rule[7:]}" in rules)
    )


# ---------------------------------------------------------------------------
# Block set: exclude protected services, suffix-fold, then write out/block.list.
# ---------------------------------------------------------------------------
BLOCK_SOURCES = (
    "anti_ad",
    "hagezi_normal",
    "hagezi_popupads",
    "tracking_protection",
    "onehosts_lite",
)


def drop_public_suffixes(hosts: Set[str]) -> Set[str]:
    """Drop a host that is itself a public suffix. More-specific names stay."""
    psl = prune.PublicSuffixes()
    return {host for host in hosts if psl.registered(host.lstrip(".")) is not None}


def build_block_set(loaded: Dict[str, Set[str]]) -> Tuple[Set[str], Set[str], Set[str]]:
    """Merge, exclude protected services, drop short roots, then suffix-fold.

    Returns (hosts, service_removed, short_roots_removed).
    """
    rec: Set[str] = set()
    for key in BLOCK_SOURCES:
        rec |= loaded[key]
    rec = {
        h for h in rec
        if not any(
            h.lstrip(".") == protected
            or h.lstrip(".").endswith("." + protected)
            or (h.startswith(".") and protected.endswith(h))
            for protected in PROTECTED_HOSTS
        )
    }
    # Before suffix folding, so specific child hosts are not collapsed away.
    rec, service_removed = drop_service_hosts(rec)
    rec.update(LOCAL_SUFFIX_HOSTS)
    rec.update(LOCAL_EXACT_HOSTS)
    # Before suffix folding, so child hosts of a denied short root stay.
    rec, short_roots_removed = drop_short_roots(rec)
    # Before suffix folding, so a public suffix does not swallow its children.
    rec = drop_public_suffixes(rec)
    rec_folded = fold_suffixes(rec)
    return rec_folded, service_removed, short_roots_removed


def main(argv: Optional[List[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    fetch_only = "--fetch-only" in args
    allow_shrink = "--allow-shrink" in args or os.environ.get("ALLOW_SHRINK") == "1"

    print("== fetch sources ==")
    status = fetch_all()

    failed_fatal = [
        key for key in SOURCES_META if not status.get(key, {}).get("ok")
    ]
    if failed_fatal:
        for key in failed_fatal:
            st = status.get(key, {})
            print(
                f"FATAL: source '{key}' has no valid download or cached file "
                f"(HTTP {st.get('code', 0)} — {st.get('note', 'missing status')})",
                file=sys.stderr,
            )
        return 1

    warn_stale_sources(status)
    if fetch_only:
        return 0

    loaded: Dict[str, Set[str]] = {}
    raw_counts: Dict[str, int] = {}
    for key, st in status.items():
        if not st["ok"] or st["kind"] in ("ipv4", "httpdns"):
            continue
        assert st["path"] is not None
        hosts = parse_hosts(st["path"], st["kind"])
        loaded[key] = hosts
        raw_counts[key] = len(hosts)
        print(f"  parsed {key}: {len(hosts)} hosts")

    rec_folded, service_removed, short_roots_removed = build_block_set(loaded)
    rec_folded, pruned = prune.apply(rec_folded, PRUNE_DIR, LOCAL_SUFFIX_HOSTS | LOCAL_EXACT_HOSTS)

    now = dt.datetime.now(SGT)
    ts = now.strftime("%Y-%m-%d %H:%M:%S UTC+8")

    OUT.mkdir(parents=True, exist_ok=True)

    header_common = [
        "# Surge DOMAIN-SET",
        f"# Generated: {ts}",
        "# Bare host: exact match; leading dot: host and subdomains",
    ]

    rec_lines = to_domainset_lines(rec_folded)
    shrink = block_shrink_error(OUT / "block.list", len(rec_lines), allow_shrink)
    if shrink:
        print(f"FATAL: {shrink}", file=sys.stderr)
        return 1

    n_rec = write_list(
        OUT / "block.list",
        rec_lines,
        header_common
        + [
            f"# Hosts: {len(rec_lines)}",
            "# Contents: " + " + ".join(SOURCES_META[key]["label"] for key in BLOCK_SOURCES),
            "# Local suffix entries: " + ", ".join(sorted(LOCAL_SUFFIX_HOSTS)),
            "# Local exact entries: " + ", ".join(sorted(LOCAL_EXACT_HOSTS)),
            "# Excludes Google/Tencent Safe Browsing, named functional-service hosts, short roots, and public suffixes",
        ],
    )
    for stale in (
        "lite.list",
        "aggressive.list",
        "merged-lite.list",
        "merged-aggressive.list",
        "recommended.list",
        "allowlist-surge.list",
        "patch-ruleset.list",
    ):
        sp = OUT / stale
        if sp.exists():
            sp.unlink()

    extra_dns: List[str] = []
    for key in ("doh_ipv4", "httpdns"):
        rules = ParseDnsRules(status[key]["path"], status[key]["kind"])
        raw_counts[key] = len(rules)
        extra_dns.extend(rules)
    dns_lines = dns_ruleset(loaded["doh_domains"], extra_dns)
    dnsCount = write_list(OUT / "dns-block-ruleset.list", dns_lines, [
        "# Surge RULE-SET: encrypted DNS and HTTPDNS endpoints",
        f"# Generated: {ts}",
        "# Sources: HaGeZi encrypted DNS domains + DoH IPv4 + BM7 BlockHttpDNS",
        "# Use without pre-matching; route Surge-generated DNS before this rule",
    ])

    stats_rows = [(SOURCES_META[key]["label"], raw_counts.get(key, 0)) for key in BLOCK_SOURCES]
    stats = "# Merge result\n\n| Source | Parsed hosts |\n|--------|-------------:|\n"
    for name, count in stats_rows:
        stats += f"| {name} | {count} |\n"
    stats += f"\n`out/block.list`: {n_rec}\n"
    stats += "\n| DNS source | Parsed rules |\n|------------|-------------:|\n"
    for key in ("doh_domains", "doh_ipv4", "httpdns"):
        stats += f"| {SOURCES_META[key]['label']} | {raw_counts[key]} |\n"
    stats += f"\n`out/dns-block-ruleset.list`: {dnsCount} (deduplicated)\n"
    (OUT / "STATS.md").write_text(stats, encoding="utf-8")

    print("\n== outputs ==")
    print(f"  block: {n_rec}")
    print(f"  service filter removed: {len(service_removed)}")
    print(f"  short-root filter removed: {len(short_roots_removed)}")
    prune.summary(
        "prune: omitted " + ", ".join(f"{count} {label}" for label, count in pruned.items()) + f" hosts; block.list {n_rec}"
    )
    if short_roots_removed:
        print("  " + ", ".join(sorted(short_roots_removed)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
