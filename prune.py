#!/usr/bin/env python3
"""
Prune step for out/block.list.

merge.py calls apply() after suffix folding. apply() only reads cached files:

  data/dead.txt    names that did not resolve (NXDOMAIN on two DoH resolvers)
  data/junk.txt    foreign-ccTLD / IDN / random-looking ad entries
  data/parked.txt  exact registered-domain entries whose address is a parking lander
  data/cloak.txt   first-party subdomains of small non-US ccTLD sites that CNAME to a tracking vendor

`python3 prune.py refresh` rewrites the caches at most once every REFRESH_DAYS
days. A failed or incomplete refresh leaves the cached files untouched, so
network trouble never prunes more.

dead.txt rows are tab separated: name, first NXDOMAIN date, optional alive-since date.
  .zone.tld   registered domain is NXDOMAIN: every suffix or exact entry under it is dead
  host.tld    exact host is NXDOMAIN: dead for an exact entry only (an NXDOMAIN apex of a
              suffix entry can still have resolvable children)
A row is dropped only after the name has resolved on every check for DEAD_RETURN_DAYS.
"""

from __future__ import annotations

import base64
import concurrent.futures
import datetime as dt
import http.client
import io
import math
import os
import re
import sys
import threading
import time
import urllib.request
import zipfile
from collections import Counter
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
REFRESH_DAYS = 7
DEAD_RETURN_DAYS = 30
STALE_WARN_DAYS = 21

RESOLVERS = (("cloudflare-dns.com", "/dns-query"), ("dns.alidns.com", "/dns-query"))
SENTINEL_ALIVE = ("www.baidu.com", "www.cloudflare.com", "www.qq.com", "dns.google")
WORKERS = 48
QUERY_TIMEOUT = 8
STAGE_DEADLINE = 2400  # seconds per resolver stage
MAX_ERROR_RATE = 0.03
MAX_DEAD_RATE = 0.30

TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
MIN_TRANCO = 900000

EASYPRIVACY_URL = "https://easylist.to/easylist/easyprivacy.txt"
TIF_URL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt"
MIN_EASYPRIVACY = 10000
MIN_TIF = 500000

# Entries that are never pruned: local pins and the named ad hosts that must stay blocked.
KEEP_RE = re.compile(
    r"pangolin|pglstatp|ctobsnssdk|wxsnsad|bilivideo|biliapi\.net|ahdohpiechei|szbdyd|mountaintoys"
)
# Tracker-named hosts are privacy entries; never pruned as junk.
TRACKER_RE = re.compile(
    r"analytic|metric|telemetr|track|stat\b|stats|pixel|beacon|collect|insight|sgtm|gtm|tagging|matomo|"
    r"piwik|umami|plausible|segment|sst\b|smetrics|measure|\blogs?\b|metrika|heatmap|rum\b|events?\b"
)
# Mainland China brand names and TLDs: never pruned as junk.
CN_RE = re.compile(
    r"qq|baidu|alibaba|aliyun|alicdn|taobao|tmall|xiaomi|miui|huawei|hicloud|oppo|heytap|vivo|"
    r"bytedance|snssdk|toutiao|douyin|kuaishou|weibo|sina|sohu|163|126\.net|netease|jd\.com|360|"
    r"iqiyi|youku|bilibili|zhihu|xiaohongshu|pinduoduo|meituan|umeng|getui|jpush|mob\.com|gdt|"
    r"sogou|cnzz|tencent|wechat|weixin|alipay|amap|autonavi|ximalaya|kugou|kuwo|miaozhen|admaster|"
    r"myqcloud|dbankcloud|hispace|71\.am"
)
CN_TLDS = frozenset({"cn", "hk", "tw", "mo"})
# Regions whose small sites are not treated as irrelevant by the cloak rule.
HOME_TLDS = CN_TLDS | frozenset("sg my jp kr th vn id ph".split())
# Two-letter TLDs that are US territories or used as generic TLDs: never counted as non-US.
US_OR_GENERIC_CC = frozenset(
    "us pr gu vi as mp um io co ai tv me cc fm ly to ws sh gg gl ac la pw vc ms so im is ag bz mn nu fo st "
    "tk ml ga cf gq".split()
)


# IANA IDN country-code TLDs and their ASCII ccTLD. Generic IDN TLDs are absent.
IDN_CCTLD = {
    "xn--lgbbat1ad8j": "dz",
    "xn--y9a3aq": "am",
    "xn--54b7fta0cc": "bd",
    "xn--90ais": "by",
    "xn--90ae": "bg",
    "xn--mgbcpq6gpa1a": "bh",
    "xn--fiqs8s": "cn",
    "xn--fiqz9s": "cn",
    "xn--wgbh1c": "eg",
    "xn--e1a4c": "eu",
    "xn--qxa6a": "eu",
    "xn--node": "ge",
    "xn--qxam": "gr",
    "xn--j6w193g": "hk",
    "xn--4dbrk0ce": "il",
    "xn--h2brj9c": "in",
    "xn--fpcrj9c3d": "in",
    "xn--gecrj9c": "in",
    "xn--s9brj9c": "in",
    "xn--45brj9c": "in",
    "xn--xkc2dl3a5ee0h": "in",
    "xn--mgbbh1a71e": "in",
    "xn--2scrj9c": "in",
    "xn--rvc1e0am3e": "in",
    "xn--45br5cyl": "in",
    "xn--3hcrj9c": "in",
    "xn--h2breg3eve": "in",
    "xn--h2brj9c8c": "in",
    "xn--mgbabk7a": "in",
    "xn--mgbgu82a": "in",
    "xn--mgba3a4f16a": "ir",
    "xn--mgba3a4fra": "ir",
    "xn--mgbtx2b": "iq",
    "xn--wgv71a": "jp",
    "xn--mgbayh7gpa": "jo",
    "xn--3e0b707e": "kr",
    "xn--6i4bt7k": "kp",
    "xn--80ao21a": "kz",
    "xn--fzc2c9e2c": "lk",
    "xn--xkc2al3hye2a": "lk",
    "xn--mgbc0a9azcg": "ma",
    "xn--d1alf": "mk",
    "xn--l1acc": "mn",
    "xn--mix082f": "mo",
    "xn--mix891f": "mo",
    "xn--mgbx4cd0ab": "my",
    "xn--mgb9awbf": "om",
    "xn--mgbai9azgqp6j": "pk",
    "xn--mgbai9a5eva00b": "pk",
    "xn--ygbi2ammx": "ps",
    "xn--wgbl6a": "qa",
    "xn--p1ai": "ru",
    "xn--90a3ac": "rs",
    "xn--mgberp4a5d4ar": "sa",
    "xn--mgbpl2fh": "sd",
    "xn--yfro4i67o": "sg",
    "xn--clchc0ea0b2g2a9gcd": "sg",
    "xn--ogbpf8fl": "sy",
    "xn--o3cw4h": "th",
    "xn--pgbs0dh": "tn",
    "xn--kprw13d": "tw",
    "xn--kpry57d": "tw",
    "xn--j1amh": "ua",
    "xn--mgbaam7a8h": "ae",
    "xn--mgb2ddes": "ye",
}


def country_tld(tld: str):
    """ASCII ccTLD for a two-letter or IDN country-code TLD, else None."""
    if len(tld) == 2:
        return tld
    return IDN_CCTLD.get(tld)


def non_us_tld(tld: str) -> bool:
    """Country-code (or IDN country-code) TLD that is not US-related. Generic TLDs are never non-US."""
    cc = country_tld(tld)
    return cc is not None and cc not in US_OR_GENERIC_CC
# Two-letter TLDs a CN/SG/EN reader can meet, including TLDs used as generic ones.
KEEP_TLDS = CN_TLDS | frozenset(
    "sg my jp kr us uk au ca nz ie in ph za id th vn co io tv me cc ai fm ly to ws sh gg gl ac la "
    "pw vc ms so im is ag bz mn nu fo st tk ml ga cf gq".split()
)

# Dedicated tracking vendors that sites reach through a CNAME on their own domain
# (first-party tagging, server-side GTM hosting, email click tracking, affiliate redirects).
CLOAK_VENDORS = frozenset(
    "stape.io stape.net stape.ai stape.cloud stape.dev dnsdelegation.io omtrdc.net adobedc.net 2o7.net "
    "eloqua.com actonsoftware.com actonservice.com bnc.lt attntags.com edgetag.io iocnt.net a8.net "
    "affilbox.cz bp01.net secure-traffic.com etracker.com rdtk.io utiq-aws.net eulerian.net rttrk.com "
    "xray-superpixel.com greylabeldelivery.com nc0.co goatcounter.com at-o.net wizaly.com actionlink.jp "
    "wt-eu02.net parsely.com dataunlocker.com ebis.ne.jp oghub.io emtag.net kib.hu piwik.pro".split()
)
# Addresses of domain-parking and for-sale landers (Afternic/GoDaddy, HugeDomains, Sedo, Trellian,
# Namecheap, expired-domain redirectors). A domain that resolves only here serves nothing to block.
PARKING_IPS = frozenset(
    "5.78.156.59 5.161.47.86 5.161.230.87 13.223.25.84 13.248.169.48 13.248.213.45 15.197.172.60 "
    "15.197.212.58 44.232.173.249 44.233.250.75 46.62.237.138 49.13.50.5 52.38.196.63 52.40.42.113 "
    "52.223.13.41 54.243.117.197 76.223.54.146 76.223.67.189 88.198.116.121 103.224.182.208 "
    "103.224.182.210 103.224.182.212 103.224.182.213 103.224.182.214 103.224.182.215 103.224.182.216 "
    "103.224.182.217 103.224.182.238 103.224.182.246 103.224.182.248 103.224.182.251 103.224.182.252 "
    "103.224.182.253 103.224.212.142 103.224.212.210 103.224.212.211 103.224.212.213 103.224.212.214 "
    "104.219.250.37 154.41.70.19 157.90.33.73 157.90.33.74 195.201.128.179 203.161.32.252 "
    "207.148.248.143".split()
)


# ---------------------------------------------------------------------------
# Public suffix list (single-label rules omitted; unknown TLD is a suffix by default)
# ---------------------------------------------------------------------------
class PublicSuffixes:
    def __init__(self, path: Path = DATA / "public_suffix_list.dat"):
        self.rules: Set[str] = set()
        self.wild: Set[str] = set()
        self.exceptions: Set[str] = set()
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("//"):
                continue
            if line.startswith("!"):
                self.exceptions.add(line[1:])
            elif line.startswith("*."):
                self.wild.add(line[2:])
            else:
                self.rules.add(line)

    def suffix_labels(self, labels: List[str]) -> int:
        """Number of labels in the public suffix of labels."""
        n = len(labels)
        best = 1
        for i in range(n):
            name = ".".join(labels[i:])
            if name in self.exceptions:
                return n - i - 1
            if name in self.rules:
                best = max(best, n - i)
            elif i + 1 < n and ".".join(labels[i + 1:]) in self.wild:
                best = max(best, n - i)
        return best

    def registered(self, host: str) -> Optional[str]:
        """eTLD+1 of host, or None when host is itself a public suffix."""
        labels = host.split(".")
        k = self.suffix_labels(labels)
        return None if len(labels) <= k else ".".join(labels[-(k + 1):])


# ---------------------------------------------------------------------------
# Cached files
# ---------------------------------------------------------------------------
Dead = Dict[str, Tuple[str, str]]  # name -> (first NXDOMAIN date, alive-since date or "")


def read_header_date(path: Path) -> Optional[dt.date]:
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("# refreshed:"):
                return dt.date.fromisoformat(line.split(":", 1)[1].strip())
            if not line.startswith("#"):
                break
    except (OSError, ValueError):
        pass
    return None


def load_dead(path: Path) -> Dead:
    rows: Dead = {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return rows
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) >= 2 and fields[0]:
            rows[fields[0]] = (fields[1], fields[2] if len(fields) > 2 else "")
    return rows


def write_dead(path: Path, rows: Dead, today: dt.date) -> None:
    lines = [
        "# Names that returned NXDOMAIN on Cloudflare and AliDNS DoH (see prune.py)",
        f"# refreshed: {today.isoformat()}",
        "# name<TAB>first NXDOMAIN date[<TAB>alive-since date]",
    ]
    lines += [f"{n}\t{a}\t{b}" if b else f"{n}\t{a}" for n, (a, b) in sorted(rows.items())]
    atomic_write(path, "\n".join(lines) + "\n")


def load_junk(path: Path) -> Set[str]:
    try:
        return {l for l in path.read_text(encoding="utf-8").splitlines() if l and not l.startswith("#")}
    except OSError:
        return set()


ENTRY_CACHES = {
    "junk.txt": "Foreign-ccTLD, IDN or random-looking ad entries (see prune.py)",
    "parked.txt": "Entries that resolve only to domain-parking landers (see prune.py)",
    "cloak.txt": "First-party tracker subdomains of small sites (see prune.py)",
}


def write_entries(path: Path, entries: Iterable[str], today: dt.date) -> None:
    lines = [
        f"# {ENTRY_CACHES[path.name]}",
        f"# refreshed: {today.isoformat()}",
    ] + sorted(entries)
    atomic_write(path, "\n".join(lines) + "\n")


write_junk = write_entries


def atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


# ---------------------------------------------------------------------------
# Applying the cached lists
# ---------------------------------------------------------------------------
def ancestors(host: str) -> List[str]:
    """host and its parents with at least two labels."""
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def is_kept(entry: str, local: Iterable[str] = ()) -> bool:
    return entry in local or bool(KEEP_RE.search(entry))


def is_dead(entry: str, dead: Dead) -> bool:
    host = entry.lstrip(".")
    if any("." + a in dead for a in ancestors(host)):
        return True
    return not entry.startswith(".") and host in dead


def apply(entries: Set[str], data_dir: Path, local: Iterable[str] = ()) -> Tuple[Set[str], Dict[str, int]]:
    """Drop cached dead, junk, parked and cloaked entries; returns (kept, counts)."""
    local = set(local)
    dead = load_dead(data_dir / "dead.txt")
    caches = [(name[:-4], load_junk(data_dir / name)) for name in ENTRY_CACHES]
    kept: Set[str] = set()
    counts = {"dead": 0, **{label: 0 for label, _ in caches}}
    for entry in entries:
        if is_kept(entry, local):
            kept.add(entry)
        elif dead and is_dead(entry, dead):
            counts["dead"] += 1
        else:
            for label, cache in caches:
                # A parked apex does not prove children of a suffix rule are parked.
                if entry in cache and not (label == "parked" and entry.startswith(".")):
                    counts[label] += 1
                    break
            else:
                kept.add(entry)
    return kept, counts


# ---------------------------------------------------------------------------
# Junk classification (used by refresh only)
# ---------------------------------------------------------------------------
def entropy(text: str) -> float:
    counts = Counter(text)
    return -sum(v / len(text) * math.log2(v / len(text)) for v in counts.values())


def random_looking(host: str) -> bool:
    for label in host.split(".")[:-1]:
        if len(label) >= 16:
            digits = sum(ch.isdigit() for ch in label) / len(label)
            if digits > 0.25 or (entropy(label) > 3.6 and label.count("-") < 2):
                return True
        if re.fullmatch(r"[0-9a-f]{12,}", label):
            return True
    return False


def foreign(host: str) -> bool:
    tld = host.rsplit(".", 1)[-1]
    if tld.startswith("xn--") or not host.isascii():
        return True
    return len(tld) == 2 and tld not in KEEP_TLDS


CJK_RE = re.compile(r"[\u4e00-\u9fff]")


def idna_text(host: str) -> str:
    """Decode punycode labels. A label that is not IDNA is left unchanged."""
    labels = []
    for label in host.lstrip(".").split("."):
        try:
            labels.append(label.encode("ascii").decode("idna"))
        except (UnicodeError, ValueError):
            labels.append(label)
    return ".".join(labels)


def has_cjk(host: str) -> bool:
    """True when a decoded label contains a CJK Unified Ideograph."""
    return bool(CJK_RE.search(idna_text(host)))


def covered(host: str, guard: Set[str]) -> bool:
    return any(a in guard for a in ancestors(host))


def guard_parents(guard: Iterable[str]) -> Set[str]:
    """Parents of guarded hosts. A suffix of one of these would cover a guarded child."""
    out: Set[str] = set()
    for item in guard:
        host = item.lstrip(".")
        labels = host.split(".")
        for i in range(1, len(labels) - 1):
            out.add(".".join(labels[i:]))
    return out


def junk_candidates(
    entries: Iterable[str],
    privacy: Set[str],
    malware: Set[str],
    local: Iterable[str] = (),
) -> Set[str]:
    """Ad or unclassified entries on foreign ccTLD / IDN / random-looking names.

    privacy: hosts from tracking-protection lists (suffix semantics); malware: threat-intel hosts.
    Entries covered by either, suffix rules that would cover a guarded child, tracker-named
    entries, CN-related entries, CJK IDN names, and kept entries are not junk.
    """
    local = set(local)
    protected_parents = guard_parents(privacy) | guard_parents(malware)
    out: Set[str] = set()
    for entry in entries:
        host = entry.lstrip(".")
        if is_kept(entry, local) or has_cjk(host) or not (foreign(host) or random_looking(host)):
            continue
        if host.rsplit(".", 1)[-1] in CN_TLDS or CN_RE.search(host):
            continue
        if TRACKER_RE.search(host) or covered(host, privacy) or covered(host, malware):
            continue
        if entry.startswith(".") and host in protected_parents:
            continue
        out.add(entry)
    return out


# ---------------------------------------------------------------------------
# DoH
# ---------------------------------------------------------------------------
def build_query(name: str) -> bytes:
    labels = name.split(".")
    if not name.isascii() or len(name) > 253 or any(not 0 < len(l) <= 63 for l in labels):
        raise ValueError(name)
    qname = b"".join(bytes([len(l)]) + l.encode("ascii") for l in labels) + b"\x00"
    return b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x01\x00\x01"


def parse_response(data: bytes) -> str:
    """NX (NXDOMAIN), OK (NOERROR, answers or not), FAIL (SERVFAIL etc.) or ERR (not a DNS reply).

    A set TC bit is ERR: a truncated message is not evidence.
    """
    if len(data) < 12 or not data[2] & 0x80 or data[2] & 0x02:
        return "ERR"
    rcode = data[3] & 0x0F
    return "NX" if rcode == 3 else "OK" if rcode == 0 else "FAIL"


def _read_name(data: bytes, pos: int) -> Tuple[str, int]:
    """Domain name at pos and the offset after it in the record (follows compression pointers)."""
    labels: List[str] = []
    end = -1
    seen: Set[int] = set()
    for _ in range(128):
        if pos >= len(data):
            raise ValueError("truncated name")
        if pos in seen:
            raise ValueError("name loop")
        seen.add(pos)
        length = data[pos]
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(data):
                raise ValueError("truncated pointer")
            if end < 0:
                end = pos + 2
            pos = (length & 0x3F) << 8 | data[pos + 1]
        elif length & 0xC0:
            raise ValueError("invalid length")
        elif length == 0:
            return ".".join(labels), (end if end >= 0 else pos + 1)
        else:
            start, stop = pos + 1, pos + 1 + length
            if stop > len(data):
                raise ValueError("truncated label")
            labels.append(data[start:stop].decode("ascii", "replace").lower())
            pos = stop
    raise ValueError("name too long")


def parse_reply(data: bytes) -> Tuple[str, Tuple[str, ...], Tuple[str, ...]]:
    """(status, IPv4 addresses, CNAME targets) of a DNS reply.

    Incomplete or malformed messages return ERR with no records so partial evidence is not used.
    The question and every declared answer, authority, and additional record are checked before
    a status is returned, including NXDOMAIN. A CNAME name must end at its declared RDLENGTH.
    """
    status = parse_response(data)
    if status == "ERR":
        return "ERR", (), ()
    try:
        pos = 12
        for _ in range(int.from_bytes(data[4:6], "big")):
            pos = _read_name(data, pos)[1] + 4
            if pos > len(data):
                raise ValueError("truncated question")
        addrs: List[str] = []
        cnames: List[str] = []
        sections = (
            int.from_bytes(data[6:8], "big"),
            int.from_bytes(data[8:10], "big"),
            int.from_bytes(data[10:12], "big"),
        )
        for section, count in enumerate(sections):
            for _ in range(count):
                _, pos = _read_name(data, pos)
                if pos + 10 > len(data):
                    raise ValueError("truncated record")
                rtype = int.from_bytes(data[pos:pos + 2], "big")
                rdlen = int.from_bytes(data[pos + 8:pos + 10], "big")
                rdata = pos + 10
                if rdata + rdlen > len(data):
                    raise ValueError("truncated rdata")
                if rtype == 5:
                    cname, cname_end = _read_name(data, rdata)
                    if cname_end != rdata + rdlen:
                        raise ValueError("truncated cname")
                    if section == 0 and status == "OK":
                        cnames.append(cname)
                elif section == 0 and status == "OK" and rtype == 1 and rdlen == 4:
                    addrs.append(".".join(str(b) for b in data[rdata:rdata + 4]))
                pos = rdata + rdlen
    except (IndexError, ValueError):
        return "ERR", (), ()
    if status != "OK":
        return status, (), ()
    return status, tuple(addrs), tuple(cnames)


class Doh:
    def __init__(self, host: str, path: str, timeout: float = QUERY_TIMEOUT):
        self.host, self.path, self.timeout = host, path, timeout
        self.local = threading.local()

    def lookup(self, name: str) -> Tuple[str, Tuple[str, ...], Tuple[str, ...]]:
        """(status, IPv4 addresses, CNAME targets); status as in parse_response."""
        try:
            wire = base64.urlsafe_b64encode(build_query(name)).rstrip(b"=").decode()
        except ValueError:
            return "ERR", (), ()
        for attempt in range(4):
            delay = 0.5 * (attempt + 1)
            try:
                conn = getattr(self.local, "conn", None)
                if conn is None:
                    conn = self.local.conn = http.client.HTTPSConnection(self.host, timeout=self.timeout)
                conn.request("GET", f"{self.path}?dns={wire}", headers={"accept": "application/dns-message"})
                resp = conn.getresponse()
                body = resp.read()
                if resp.status == 200:
                    return parse_reply(body)
                if resp.status == 429:
                    retry_after = resp.getheader("Retry-After", "")
                    delay = min(float(retry_after), 30) if retry_after.isdigit() else 4.0 * 2 ** attempt
            except (OSError, http.client.HTTPException):
                pass
            self.local.conn = None
            time.sleep(delay)
        return "ERR", (), ()

    def query(self, name: str) -> str:
        return self.lookup(name)[0]


class RefreshAborted(Exception):
    pass


def resolve_all(
    names: List[str], query: Callable[[str], str], deadline: float, workers: int = WORKERS
) -> Dict[str, str]:
    """Resolve every name or raise RefreshAborted (deadline, or too many errors)."""
    results: Dict[str, str] = {}
    errors = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {}
        it = iter(names)
        pending = set()
        done_count = 0
        try:
            while True:
                while len(pending) < workers * 4:
                    name = next(it, None)
                    if name is None:
                        break
                    future = pool.submit(query, name)
                    futures[future] = name
                    pending.add(future)
                if not pending:
                    break
                finished, pending = concurrent.futures.wait(
                    pending, timeout=5, return_when=concurrent.futures.FIRST_COMPLETED
                )
                for future in finished:
                    status = future.result()
                    results[futures.pop(future)] = status
                    errors += status in ("ERR", "FAIL")
                    done_count += 1
                if time.monotonic() > deadline:
                    raise RefreshAborted("deadline")
                if done_count >= 500 and errors / done_count > MAX_ERROR_RATE:
                    raise RefreshAborted(f"error rate {errors}/{done_count}")
        except BaseException:
            for future in pending:
                future.cancel()
            raise
    if errors / max(len(names), 1) > MAX_ERROR_RATE:
        raise RefreshAborted(f"error rate {errors}/{len(names)}")
    return results


def probe_names(entries: Iterable[str], psl: PublicSuffixes) -> Set[str]:
    """DNS probes: .zone for suffix entries (registered domain), host for exact entries."""
    probes: Set[str] = set()
    for entry in entries:
        host = entry.lstrip(".")
        if entry.startswith("."):
            registered = psl.registered(host)
            if registered:
                probes.add("." + registered)
        else:
            probes.add(host)
    return probes


def update_dead(
    old: Dead,
    probes: Set[str],
    first: Dict[str, str],
    second: Dict[str, str],
    today: dt.date,
) -> Dead:
    """Merge one check into the cached rows.

    first: status of every probe on resolver 1; second: status on resolver 2 for probes that were NX on resolver 1.
    Dead needs NX on both. Alive needs OK on either resolver. Anything else leaves a row unchanged.
    """
    new: Dead = {}
    for name in probes:
        s1 = first.get(name, "ERR")
        s2 = second.get(name, "ERR")
        row = old.get(name)
        if s1 == "NX" and s2 == "NX":
            new[name] = (row[0] if row else today.isoformat(), "")
        elif row:
            if "OK" in (s1, s2):
                since = dt.date.fromisoformat(row[1]) if row[1] else today
                if (today - since).days >= DEAD_RETURN_DAYS:
                    continue
                new[name] = (row[0], since.isoformat())
            else:
                new[name] = row
    return new


def refresh_dead(entries: Set[str], psl: PublicSuffixes, today: dt.date, clients=None, log=print) -> Dead:
    clients = clients or [Doh(h, p).query for h, p in RESOLVERS]
    for query in clients:
        for name in SENTINEL_ALIVE:
            if query(name) != "OK":
                raise RefreshAborted(f"sentinel {name} did not resolve")
        if query(f"nx-{int(time.time())}-sentinel.com") != "NX":
            raise RefreshAborted("sentinel NXDOMAIN not reported")
    probes = probe_names(entries, psl)
    old = load_dead(DATA / "dead.txt")
    names = sorted(probes)
    t0 = time.monotonic()
    first = resolve_all(names, lambda n: clients[0](n.lstrip(".")), t0 + STAGE_DEADLINE)
    nx = [n for n, s in first.items() if s == "NX"]
    log(f"  resolver 1: {len(names)} names, {len(nx)} NXDOMAIN, {time.monotonic() - t0:.0f}s")
    if len(nx) / max(len(names), 1) > MAX_DEAD_RATE:
        raise RefreshAborted("implausible NXDOMAIN rate")
    second = resolve_all(nx, lambda n: clients[1](n.lstrip(".")), time.monotonic() + STAGE_DEADLINE)
    log(f"  resolver 2: {len(nx)} names, {sum(s == 'NX' for s in second.values())} NXDOMAIN, {time.monotonic() - t0:.0f}s")
    return update_dead(old, probes, first, second, today)


def cached_pruned(entry: str, dead: Optional[Dead], junk: Set[str]) -> bool:
    """True when entry is already omitted by the dead or junk cache."""
    if entry in junk:
        return True
    return bool(dead) and is_dead(entry, dead)


def cloak_candidates(
    entries: Iterable[str],
    psl: PublicSuffixes,
    ranked: Set[str],
    local: Iterable[str] = (),
    dead: Optional[Dead] = None,
    junk: Optional[Iterable[str]] = None,
) -> Set[str]:
    """Subdomain entries of a site on a non-US country-code TLD outside the Tranco top million.

    Generic TLDs (.com, .net, .org, ...) and CN or nearby regions are never candidates.
    Names already listed in dead or junk are skipped."""
    local = set(local)
    junk_set = set(junk or ())
    out: Set[str] = set()
    for entry in entries:
        if cached_pruned(entry, dead, junk_set):
            continue
        host = entry.lstrip(".")
        registered = psl.registered(host)
        if registered is None or registered == host or registered in ranked or is_kept(entry, local):
            continue
        tld = registered.rsplit(".", 1)[-1]
        if not non_us_tld(tld) or country_tld(tld) in HOME_TLDS or CN_RE.search(host):
            continue
        out.add(entry)
    return out


def parked_candidates(
    entries: Iterable[str],
    psl: PublicSuffixes,
    local: Iterable[str] = (),
    dead: Optional[Dead] = None,
    junk: Optional[Iterable[str]] = None,
) -> Set[str]:
    """Exact entries that name a registered domain itself, excluding CN-related and kept ones.

    Suffix rules are not candidates: an apex parking address does not prove its children are parked.
    Names already listed in dead or junk are skipped.
    """
    local = set(local)
    junk_set = set(junk or ())
    return {
        entry for entry in entries
        if not entry.startswith(".")
        and psl.registered(entry) == entry
        and not is_kept(entry, local) and not CN_RE.search(entry) and entry.rsplit(".", 1)[-1] not in CN_TLDS
        and not cached_pruned(entry, dead, junk_set)
    }


def is_cloaked(cnames: Iterable[str]) -> bool:
    return any(a in CLOAK_VENDORS for target in cnames for a in ancestors(target))


def is_parked(addrs: Tuple[str, ...]) -> bool:
    return bool(addrs) and all(a in PARKING_IPS for a in addrs)


def refresh_dns_classes(
    entries: Set[str],
    psl: PublicSuffixes,
    ranked: Optional[Set[str]],
    local: Iterable[str] = (),
    lookup: Optional[Callable] = None,
    log=print,
    dead: Optional[Dead] = None,
    junk: Optional[Iterable[str]] = None,
) -> Tuple[Set[str], Optional[Set[str]]]:
    """(parked entries, cloaked entries); cloaked is None without the ranked list. One lookup per host.

    Names already listed in dead or junk are not queried.
    """
    lookup = lookup or Doh(*RESOLVERS[0]).lookup
    for name in SENTINEL_ALIVE:
        if lookup(name)[0] != "OK":
            raise RefreshAborted(f"sentinel {name} did not resolve")
    parked_c = parked_candidates(entries, psl, local, dead, junk)
    cloak_c = cloak_candidates(entries, psl, ranked, local, dead, junk) if ranked else set()
    names = sorted({e.lstrip(".") for e in parked_c | cloak_c})
    answers: Dict[str, Tuple[str, ...]] = {}

    def query(name: str) -> str:
        status, addrs, cnames = lookup(name)
        answers[name] = (addrs, cnames) if status == "OK" else ((), ())
        return status

    t0 = time.monotonic()
    resolve_all(names, query, t0 + STAGE_DEADLINE)
    parked = {e for e in parked_c if is_parked(answers.get(e.lstrip("."), ((), ()))[0])}
    cloaked = {e for e in cloak_c if is_cloaked(answers.get(e.lstrip("."), ((), ()))[1])}
    log(f"  {len(names)} lookups: {len(parked)} parked, {len(cloaked)} cloaked, {time.monotonic() - t0:.0f}s")
    if len(names) >= 1000 and not (parked or cloaked):
        raise RefreshAborted("no parked or cloaked host found")
    return parked, (cloaked if ranked else None)


def combine_guards(tracking: Iterable[str], easyprivacy_text: str, tif_text: str) -> Tuple[Set[str], Set[str]]:
    """Privacy and malware guard hosts. Each downloaded list is validated before it is combined."""
    easy = parse_easyprivacy(easyprivacy_text)
    if len(easy) < MIN_EASYPRIVACY:
        raise OSError("easyprivacy too small")
    malware = parse_plain(tif_text)
    if len(malware) < MIN_TIF:
        raise OSError("tif too small")
    privacy = {host.lstrip(".") for host in tracking} | easy
    return privacy, malware


def fetch_bytes(url: str, timeout: int = 120) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "surge-adblock-prune/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status != 200:
            raise OSError(f"HTTP {resp.status}")
        return resp.read()


def fetch_text(url: str, timeout: int = 120) -> str:
    return fetch_bytes(url, timeout).decode("utf-8", errors="replace")


def parse_tranco(data: bytes) -> Set[str]:
    """Domains of a Tranco top-1m.csv.zip."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        text = archive.read(archive.namelist()[0]).decode("utf-8", errors="replace")
    return {line.split(",", 1)[1].strip().lower() for line in text.splitlines() if "," in line}


def parse_easyprivacy(text: str) -> Set[str]:
    hosts = set()
    for line in text.splitlines():
        m = re.match(r"^\|\|([a-z0-9][a-z0-9.-]*\.[a-z0-9-]+)\^(\$.*)?$", line.strip(), re.I)
        if m:
            hosts.add(m.group(1).lower())
    return hosts


def parse_plain(text: str) -> Set[str]:
    hosts = set()
    for line in text.splitlines():
        line = line.strip().lower()
        if line and line[0] not in "#!":
            hosts.add(line.lstrip("*.").lstrip("."))
    return hosts


def summary(*lines: str) -> None:
    """Print lines and append them to the GitHub Actions step summary when available."""
    print("\n".join(lines))
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n\n")


def warn_if_stale(today: dt.date, data_dir: Optional[Path] = None) -> None:
    data_dir = data_dir or DATA
    for name in ("dead.txt", *ENTRY_CACHES):
        last = read_header_date(data_dir / name)
        if last is None or (today - last).days > STALE_WARN_DAYS:
            print(f"::warning::data/{name} is {'missing' if last is None else f'{(today - last).days} days old'}")


# ---------------------------------------------------------------------------
# refresh command
# ---------------------------------------------------------------------------
def refresh(force: bool = False, today: Optional[dt.date] = None) -> int:
    import merge  # deferred: merge imports this module

    today = today or dt.datetime.now(dt.timezone.utc).date()
    dead_path, junk_path = DATA / "dead.txt", DATA / "junk.txt"

    def due(path: Path) -> bool:
        last = read_header_date(path)
        return force or last is None or (today - last).days >= REFRESH_DAYS

    do_dead, do_junk = due(dead_path), due(junk_path)
    do_dns = due(DATA / "parked.txt") or due(DATA / "cloak.txt")
    if not (do_dead or do_junk or do_dns):
        summary("prune refresh: skipped, caches are current")
        warn_if_stale(today)
        return 0
    started = time.monotonic()
    report = []
    loaded = {}
    for key in merge.BLOCK_SOURCES:
        meta = merge.SOURCES_META[key]
        loaded[key] = merge.parse_hosts(merge.SOURCES / meta["file"], meta["kind"])
    entries, _, _ = merge.build_block_set(loaded)
    local = merge.LOCAL_SUFFIX_HOSTS | merge.LOCAL_EXACT_HOSTS

    if do_dead:
        try:
            dead = refresh_dead(entries, PublicSuffixes(), today)
            write_dead(dead_path, dead, today)
            report.append(f"dead.txt refreshed: {len(dead)} names")
        except (RefreshAborted, OSError) as error:
            report.append(f"dead.txt refresh skipped, cache kept ({error})")

    if do_junk:
        try:
            privacy, malware = combine_guards(
                loaded["tracking_protection"], fetch_text(EASYPRIVACY_URL), fetch_text(TIF_URL)
            )
            junk = junk_candidates(entries, privacy, malware, local)
            write_junk(junk_path, junk, today)
            report.append(f"junk.txt refreshed: {len(junk)} entries")
        except (OSError, ValueError) as error:
            report.append(f"junk.txt refresh skipped, cache kept ({error})")

    if do_dns:
        try:
            try:
                ranked = parse_tranco(fetch_bytes(TRANCO_URL))
                if len(ranked) < MIN_TRANCO:
                    raise OSError("ranked list too small")
            except (OSError, ValueError, zipfile.BadZipFile) as error:
                ranked = None
                report.append(f"cloak.txt refresh skipped, cache kept ({error})")
            parked, cloaked = refresh_dns_classes(
                entries, PublicSuffixes(), ranked, local,
                dead=load_dead(dead_path), junk=load_junk(junk_path),
            )
            write_entries(DATA / "parked.txt", parked, today)
            report.append(f"parked.txt refreshed: {len(parked)} entries")
            if cloaked is not None:
                write_entries(DATA / "cloak.txt", cloaked, today)
                report.append(f"cloak.txt refreshed: {len(cloaked)} entries")
        except (RefreshAborted, OSError) as error:
            report.append(f"parked.txt and cloak.txt refresh skipped, caches kept ({error})")
    summary("prune refresh: " + "; ".join(report) + f"; {time.monotonic() - started:.0f}s")
    warn_if_stale(today)
    return 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["refresh"]:
        sys.exit(refresh(force="--force" in sys.argv))
    sys.exit("usage: prune.py refresh [--force]")
