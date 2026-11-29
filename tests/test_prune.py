import contextlib
import datetime as dt
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import merge
import prune

TODAY = dt.date(2026, 11, 28)
LOCAL = merge.LOCAL_SUFFIX_HOSTS | merge.LOCAL_EXACT_HOSTS
GUARDED = {
    ".pangolin.snssdk.com",
    ".api-access.pangolin-sdk-toutiao5.com",
    ".pglstatp-sdk-toutiao.com",
    ".ctobsnssdk.com",
    ".wxsnsad.tc.qq.com",
}


def write_data(directory, dead="", junk="", cloak=""):
    for name, text in (("dead", dead), ("junk", junk), ("cloak", cloak)):
        (directory / f"{name}.txt").write_text("# refreshed: 2026-11-27\n" + text)


class ApplyTests(unittest.TestCase):
    def test_dead_zone_and_exact_rows(self):
        dead = {".gone.com": ("2026-11-01", ""), "gone-host.example.org": ("2026-11-01", "")}
        self.assertTrue(prune.is_dead(".ads.gone.com", dead))
        self.assertTrue(prune.is_dead("a.gone.com", dead))
        self.assertTrue(prune.is_dead(".gone.com", dead))
        self.assertTrue(prune.is_dead("gone-host.example.org", dead))
        # An NXDOMAIN apex of a suffix entry does not prove its children are gone.
        self.assertFalse(prune.is_dead(".gone-host.example.org", dead))
        self.assertFalse(prune.is_dead(".other.example.org", dead))
        self.assertFalse(prune.is_dead(".notgone.com", dead))

    def test_guard_entries_survive_dead_and_junk(self):
        protected = set(GUARDED) | set(LOCAL)
        entries = protected | {".dead.com", ".junk.de", ".kept.com"}
        dead = "".join(f"{e}\t2026-01-01\n" for e in protected | {".dead.com"})
        with tempfile.TemporaryDirectory() as directory:
            data = Path(directory)
            write_data(data, dead=dead, junk="".join(e + "\n" for e in protected | {".junk.de"}))
            kept, counts = prune.apply(entries, data, LOCAL)
        self.assertEqual(kept, protected | {".kept.com"})
        self.assertEqual(counts, {"dead": 1, "junk": 1, "cloak": 0})

    def test_apply_without_cache_prunes_nothing(self):
        entries = {".a.com", "b.example.net", ".c.de"}
        with tempfile.TemporaryDirectory() as directory:
            kept, counts = prune.apply(entries, Path(directory), LOCAL)
        self.assertEqual(kept, entries)
        self.assertEqual(counts, {"dead": 0, "junk": 0, "cloak": 0})

    def test_junk_list_is_exact_match(self):
        with tempfile.TemporaryDirectory() as directory:
            data = Path(directory)
            write_data(data, junk=".adscale.de\n")
            kept, counts = prune.apply({".adscale.de", ".x.adscale.de", "adscale.de"}, data, LOCAL)
        self.assertEqual(kept, {".x.adscale.de", "adscale.de"})
        self.assertEqual(counts["junk"], 1)


class JunkTests(unittest.TestCase):
    def junk(self, entries, privacy=(), malware=()):
        return prune.junk_candidates(entries, set(privacy), set(malware), LOCAL)

    def test_ad_junk_on_foreign_or_random_names(self):
        entries = {".adscale.de", ".banners.news1.co.il", ".k15eyex4iy6rulx3.cyou", ".ads.example.com", ".wbid.ru"}
        self.assertEqual(
            self.junk(entries),
            {".adscale.de", ".banners.news1.co.il", ".k15eyex4iy6rulx3.cyou", ".wbid.ru"},
        )

    def test_privacy_tracker_malware_and_cn_are_not_junk(self):
        entries = {
            ".sgtm.shop.de",            # tracker-named
            ".analytics.example.fr",
            ".stat.blogg.se",
            ".pixel-abc.ru",
            ".plain-privacy.nl",        # in a tracking-protection list
            ".sub.plain-privacy2.nl",   # parent in a tracking-protection list
            ".phish-shop.br",           # in threat intel
            ".ad.qq.ru",                # CN label
            ".adserver.example.cn",     # CN TLD
            ".ad.example.hk",
            ".msg.71.am",               # CN vendor on a foreign TLD
            ".adstore-1252524079.file.myqcloud.com.de",
            ".cdn.dbankcloud.ru",
            ".x.hispace.eu",
            ".control-ad.de",           # control: plain foreign ad host is junk
            ".admatic.de",              # suffix covering a guarded descendant
        }
        junk = self.junk(
            entries,
            privacy={"plain-privacy.nl", "plain-privacy2.nl", "dsp-service.admatic.de"},
            malware={"phish-shop.br"},
        )
        self.assertEqual(junk, {".control-ad.de"})

    def test_keep_list_is_not_junk(self):
        entries = {".pglstatp-toutiao.de", ".a.wxsnsad.tc.qq.com", ".ahdohpiechei.com", "ali-bj-pcdn-08.biliapi.net"} | GUARDED
        self.assertEqual(self.junk(entries), set())

    def test_foreign_and_random_helpers(self):
        for host in ("a.de", "a.com.br", "a.xn--p1ai", "a.eu", "a.ru", "xn--i7qt52bvsr0u0a.com"):
            self.assertTrue(prune.foreign(host), host)
        for host in ("a.com", "a.cn", "a.sg", "a.co.uk", "a.io", "a.tv", "a.net", "a.hk"):
            self.assertFalse(prune.foreign(host), host)
        self.assertTrue(prune.random_looking("fnjyke44je42x892o7wy2lgxg8.cfd"))
        self.assertTrue(prune.random_looking("459517eb349739b.com"))
        self.assertFalse(prune.random_looking("ads.example.com"))

    def test_cjk_idn_is_not_junk(self):
        entries = {
            ".xn--wxtr9fwyxk9c.xn--io0a7i",  # 百度科技.网络
            ".xn--xhq9mt12cf5v.xn--io0a7i",  # 京东科技.网络
            ".xn--wxt79hbyb675a.online",     # 百度数据.online
            ".xn--i7qt52bvsr0u0a.com",       # 雷军科技.com
            ".xn--cksr0aw0dr1f8n8a1xm.com",  # 电影天堂官网.com
            ".ads.example.de",
        }
        self.assertEqual(self.junk(entries), {".ads.example.de"})
        self.assertEqual(prune.idna_text("xn--wxtr9fwyxk9c.xn--io0a7i"), "百度科技.网络")
        self.assertEqual(prune.idna_text("xn--xhq9mt12cf5v.xn--io0a7i"), "京东科技.网络")
        self.assertEqual(prune.idna_text("xn--wxt79hbyb675a.online"), "百度数据.online")
        self.assertEqual(prune.idna_text("xn--i7qt52bvsr0u0a.com"), "雷军科技.com")
        self.assertEqual(prune.idna_text("xn--cksr0aw0dr1f8n8a1xm.com"), "电影天堂官网.com")
        self.assertTrue(prune.has_cjk("xn--wxtr9fwyxk9c.xn--io0a7i"))
        self.assertFalse(prune.has_cjk("ads.example.de"))
        self.assertEqual(self.junk({".xn--.de"}), {".xn--.de"})
        cached = [entry for entry in prune.load_junk(prune.DATA / "junk.txt") if prune.has_cjk(entry)]
        self.assertEqual(cached, [])


    def test_cn_labels_do_not_match_substrings(self):
        self.assertIsNone(prune.CN_RE.search("0hqq3dnjf.com"))
        self.assertIsNone(prune.CN_RE.search("survivorsbenefits.com"))
        self.assertIsNone(prune.CN_RE.search("qq-ad.ru"))
        self.assertIsNone(prune.CN_RE.search("notjd.com"))
        for host in ("qq.com", "ads.qq.com", "bytegecko.com", "foo.bytegecko.com", "jd.com", "api.jd.com", "126.net", "msg.71.am"):
            self.assertIsNotNone(prune.CN_RE.search(host), host)

    def test_known_ad_parents_are_not_junk(self):
        entries = {
            ".an.yandex.ru",
            ".ads.yandex.ru",
            ".advertising.yandex.ru",
            ".adv.yandex.ru",
            ".direct.yandex.ru",
            ".clck.yandex.ru",
            ".ads.edadeal.yandex.ru",
            ".adservice.google.de",
            ".adservice.google.co.uk",
            ".doubleclick.de",
            ".tiktokv.eu",
            ".ad.tiktokv.eu",
            ".tiktokw.eu",
            ".cdn.chinaliftoff-creatives.io",
            ".plain-ad.de",
        }
        self.assertEqual(self.junk(entries), {".ads.edadeal.yandex.ru", ".plain-ad.de"})
        with tempfile.TemporaryDirectory() as directory:
            data = Path(directory)
            protected = "\n".join(entry for entry in entries if entry != ".plain-ad.de") + "\n"
            write_data(data, junk=protected + ".plain-ad.de\n")
            kept, counts = prune.apply(entries, data, LOCAL)
        self.assertIn(".plain-ad.de", entries - kept)
        self.assertEqual(counts["junk"], 2)
        for entry in entries - {".plain-ad.de", ".ads.edadeal.yandex.ru"}:
            self.assertIn(entry, kept)

    def test_cloak_cache(self):
        entries = {".sst.shop.de", ".keep.com"} | set(GUARDED)
        with tempfile.TemporaryDirectory() as directory:
            data = Path(directory)
            write_data(data, cloak=".sst.shop.de\n" + "".join(e + "\n" for e in GUARDED))
            kept, counts = prune.apply(entries, data, LOCAL)
        self.assertEqual(kept, {".keep.com"} | set(GUARDED))
        self.assertEqual(counts, {"dead": 0, "junk": 0, "cloak": 1})


class PublicSuffixTests(unittest.TestCase):
    def test_registered_domain(self):
        psl = prune.PublicSuffixes()
        self.assertEqual(psl.registered("a.b.example.com"), "example.com")
        self.assertEqual(psl.registered("x.y.co.uk"), "y.co.uk")
        self.assertEqual(psl.registered("a.example.com.cn"), "example.com.cn")
        self.assertEqual(psl.registered("a.b.unknowntld"), "b.unknowntld")
        self.assertIsNone(psl.registered("co.uk"))
        self.assertEqual(psl.registered("www.ck"), "www.ck")      # exception rule
        self.assertEqual(psl.registered("a.b.ck"), "a.b.ck")      # wildcard rule

    def test_probe_names(self):
        psl = prune.PublicSuffixes()
        probes = prune.probe_names({".a.b.example.com", "host.example.org", ".example.co.uk", ".co.uk"}, psl)
        self.assertEqual(probes, {".example.com", "host.example.org", ".example.co.uk"})


class UpdateDeadTests(unittest.TestCase):
    def update(self, old, first, second, probes=None, today=TODAY):
        return prune.update_dead(old, set(probes or first), first, second, today)

    def test_new_dead_needs_both_resolvers(self):
        first = {".a.com": "NX", ".b.com": "NX", ".c.com": "NX", ".d.com": "OK", ".e.com": "ERR"}
        second = {".a.com": "NX", ".b.com": "OK", ".c.com": "ERR"}
        self.assertEqual(self.update({}, first, second), {".a.com": ("2026-11-28", "")})

    def test_failures_never_add_or_remove_rows(self):
        old = {".a.com": ("2026-10-01", ""), ".b.com": ("2026-10-01", "2026-10-20")}
        for status in ("ERR", "FAIL"):
            first = {n: status for n in (".a.com", ".b.com", ".c.com")}
            self.assertEqual(self.update(old, first, {}), old)
        # resolver 2 failed after resolver 1 saw NX: rows stay, no new rows
        first = {".a.com": "NX", ".b.com": "NX", ".c.com": "NX"}
        new = self.update(old, first, {".a.com": "ERR", ".b.com": "ERR", ".c.com": "ERR"})
        self.assertEqual(new, old)

    def test_resolved_name_is_dropped_immediately(self):
        old = {".a.com": ("2026-09-01", ""), ".b.com": ("2026-09-01", "2026-11-01")}
        probes = {".a.com", ".b.com"}
        self.assertEqual(self.update(old, {".a.com": "OK", ".b.com": "NX"}, {".b.com": "OK"}, probes), {})
        self.assertEqual(self.update(old, {".a.com": "ERR", ".b.com": "ERR"}, {}, probes), old)
        self.assertEqual(
            self.update(old, {".a.com": "NX"}, {".a.com": "NX"}, {".a.com"}),
            {".a.com": ("2026-09-01", "")},
        )

    def test_alive_on_either_resolver_drops_the_row(self):
        old = {".a.com": ("2026-09-01", ""), ".b.com": ("2026-09-01", "")}
        new = self.update(old, {".a.com": "NX", ".b.com": "OK"}, {".a.com": "OK"})
        self.assertEqual(new, {})

    def test_stale_cache_warning(self):
        with tempfile.TemporaryDirectory() as directory:
            data = Path(directory)
            write_data(data)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                prune.warn_if_stale(dt.date(2026, 12, 18), data)
                self.assertEqual(out.getvalue(), "")
                prune.warn_if_stale(dt.date(2026, 12, 19), data)
            self.assertEqual(out.getvalue().count("::warning::"), 3)

    def test_rows_for_names_no_longer_listed_are_dropped(self):
        old = {".a.com": ("2026-10-01", ""), ".gone.com": ("2026-10-01", "")}
        self.assertEqual(self.update(old, {".a.com": "ERR"}, {}, {".a.com"}), {".a.com": ("2026-10-01", "")})

    def test_write_and_load_round_trip(self):
        rows = {".a.com": ("2026-10-01", ""), "h.example.org": ("2026-10-02", "2026-11-01")}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "dead.txt"
            prune.write_dead(path, rows, TODAY)
            self.assertEqual(prune.load_dead(path), rows)
            self.assertEqual(prune.read_header_date(path), TODAY)


def reply(rcode=0, answers=()):
    """DNS reply for a.example.com; answers are (type, rdata) with name pointers to the question."""
    qname = b"\x01a\x07example\x03com\x00"
    out = b"\x00\x00\x81" + bytes([0x80 | rcode]) + b"\x00\x01" + len(answers).to_bytes(2, "big") + b"\x00" * 4
    out += qname + b"\x00\x01\x00\x01"
    for rtype, rdata in answers:
        out += b"\xc0\x0c" + rtype.to_bytes(2, "big") + b"\x00\x01\x00\x00\x00\x3c" + len(rdata).to_bytes(2, "big") + rdata
    return out


class ReplyTests(unittest.TestCase):
    def test_cname_and_address_records(self):
        cname = b"\x03euo\x05stape\x03net\x00"
        data = reply(0, [(5, cname), (1, bytes([51, 159, 87, 232])), (28, bytes(16))])
        self.assertEqual(prune.parse_reply(data), ("OK", ("51.159.87.232",), ("euo.stape.net",)))

    def test_compressed_cname_target(self):
        data = reply(0, [(5, b"\x02ns\xc0\x0e")])  # ns + pointer to example.com in the question
        self.assertEqual(prune.parse_reply(data)[2], ("ns.example.com",))

    def test_non_ok_and_truncated_replies(self):
        self.assertEqual(prune.parse_reply(reply(3)), ("NX", (), ()))
        self.assertEqual(prune.parse_reply(reply(0, [(1, bytes(4))])[:-3]), ("ERR", (), ()))
        self.assertEqual(prune.parse_reply(b"x"), ("ERR", (), ()))
        truncated = bytearray(reply(0, [(1, bytes([1, 2, 3, 4]))]))
        truncated[2] |= 0x02
        self.assertEqual(prune.parse_response(bytes(truncated)), "ERR")
        self.assertEqual(prune.parse_reply(bytes(truncated)), ("ERR", (), ()))
        truncated_nx = bytearray(reply(3))
        truncated_nx[2] |= 0x02
        self.assertEqual(prune.parse_reply(bytes(truncated_nx)), ("ERR", (), ()))
        for offset in (8, 10):
            short = bytearray(reply(0 if offset == 8 else 3))
            short[offset:offset + 2] = (1).to_bytes(2, "big")
            self.assertEqual(prune.parse_reply(bytes(short)), ("ERR", (), ()))
        self.assertEqual(prune.parse_reply(reply(3)[:-4]), ("ERR", (), ()))
        complete = bytearray(reply(0, [(1, bytes([1, 2, 3, 4]))]))
        ns = b"\xc0\x0c" + (2).to_bytes(2, "big") + b"\x00\x01\x00\x00\x00\x3c" + (2).to_bytes(2, "big") + b"\xc0\x0e"
        extra = b"\xc0\x0c" + (1).to_bytes(2, "big") + b"\x00\x01\x00\x00\x00\x3c" + (4).to_bytes(2, "big") + bytes([9, 9, 9, 9])
        complete[8:10] = (1).to_bytes(2, "big")
        complete[10:12] = (1).to_bytes(2, "big")
        complete += ns + extra
        self.assertEqual(prune.parse_reply(bytes(complete)), ("OK", ("1.2.3.4",), ()))

    def test_cname_rdlength_must_cover_name(self):
        cname = b"\x03euo\x05stape\x03net\x00"
        packet = bytearray(reply(0, [(5, cname)]))
        rdlen_at = len(packet) - len(cname) - 2
        packet[rdlen_at:rdlen_at + 2] = (1).to_bytes(2, "big")
        self.assertEqual(prune.parse_reply(bytes(packet)), ("ERR", (), ()))


class DnsClassTests(unittest.TestCase):
    PSL = prune.PublicSuffixes()
    RANKED = {"bigshop.com", "popular.de"}

    def test_cloak_candidates(self):
        entries = {
            ".sst.smallshop.de", ".metrics.bigshop.com", ".sst.popular.de", ".smallshop.de", ".sst.shop.co.jp",
            ".sst.tiny.sg", ".sst.qq-fan.com", ".sst.cnshop.cn", ".sst.pangolin-shop.com", ".co.uk",
            ".sst.shop.co.uk", ".sst.shop.com", ".sst.shop.io", ".sst.shop.us", ".sst.shop.xn--p1ai",
            ".sst.shop.com.br", ".sst.shop.xn--fiqs8s", ".sst.shop.xn--55qx5d",
        }
        got = prune.cloak_candidates(entries, self.PSL, self.RANKED, LOCAL)
        self.assertEqual(got, {".sst.smallshop.de", ".sst.shop.co.uk", ".sst.shop.xn--p1ai", ".sst.shop.com.br"})

    def test_non_us_tld(self):
        for tld in ("de", "uk", "br", "in", "xn--p1ai", "xn--fiqs8s"):
            self.assertTrue(prune.non_us_tld(tld), tld)
        for tld in ("com", "net", "org", "app", "dev", "us", "io", "co", "ai", "tv", "pr", "xn--55qx5d"):
            self.assertFalse(prune.non_us_tld(tld), tld)

    def test_cloak_skips_dead_and_junk(self):
        entries = {
            "gone.com",
            "junkapex.com",
            ".sst.smallshop.de",
            ".sst.other.de",
            ".sst.junk.de",
            ".sst.shop.com",
        }
        dead = {".other.de": ("2026-11-01", ""), "gone.com": ("2026-11-01", "")}
        junk = {".sst.junk.de", "junkapex.com"}
        self.assertEqual(
            prune.cloak_candidates(entries, self.PSL, self.RANKED, LOCAL, dead, junk),
            {".sst.smallshop.de"},
        )

    def test_vendor_and_parking_matching(self):
        self.assertTrue(prune.is_cloaked(["x.eu.stape.net"]))
        self.assertTrue(prune.is_cloaked(["a.b.c.omtrdc.net", "other.com"]))
        self.assertFalse(prune.is_cloaked(["stape.net.evil.com", "cdn.example.com"]))
        self.assertFalse(prune.is_cloaked([]))

    def lookup_for(self, table):
        def lookup(name):
            return table.get(name, ("OK", ("1.2.3.4",), ())) if name not in prune.SENTINEL_ALIVE else ("OK", (), ())
        return lookup

    def test_refresh_dns_classes(self):
        table = {
            "sst.smallshop.de": ("OK", ("5.6.7.8",), ("euo.stape.net",)),
            "metrics.other.de": ("OK", ("5.6.7.8",), ("cdn.example.com",)),
        }
        entries = {".live.com", ".sst.smallshop.de", ".metrics.other.de"}
        cloaked = prune.refresh_dns_classes(
            entries, self.PSL, self.RANKED, lookup=self.lookup_for(table), log=lambda *a: None)
        self.assertEqual(cloaked, {".sst.smallshop.de"})
        self.assertIsNone(prune.refresh_dns_classes(
            entries, self.PSL, None, lookup=self.lookup_for(table), log=lambda *a: None))

    def test_refresh_dns_classes_skips_pruned_names(self):
        seen = []

        def lookup(name):
            seen.append(name)
            if name in prune.SENTINEL_ALIVE:
                return ("OK", (), ())
            return ("OK", ("1.2.3.4",), ())

        entries = {"gone.com", ".sst.smallshop.de", ".sst.junk.de"}
        dead = {"gone.com": ("2026-11-01", "")}
        junk = {".sst.junk.de"}
        cloaked = prune.refresh_dns_classes(
            entries, self.PSL, self.RANKED, lookup=lookup, log=lambda *a: None, dead=dead, junk=junk)
        self.assertEqual(cloaked, set())
        self.assertIn("sst.smallshop.de", seen)
        self.assertNotIn("gone.com", seen)
        self.assertNotIn("sst.junk.de", seen)

    def test_sentinel_failure_and_empty_result_abort(self):
        with self.assertRaises(prune.RefreshAborted):
            prune.refresh_dns_classes({".a.com"}, self.PSL, self.RANKED, lookup=lambda n: ("FAIL", (), ()),
                                      log=lambda *a: None)
        entries = {f".sst.shop{i}.de" for i in range(1500)}
        with self.assertRaises(prune.RefreshAborted):
            prune.refresh_dns_classes(entries, self.PSL, self.RANKED, lookup=self.lookup_for({}),
                                      log=lambda *a: None)

    def test_parse_tranco(self):
        import io, zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("top-1m.csv", "1,Google.com\n2,example.org\n")
        self.assertEqual(prune.parse_tranco(buf.getvalue()), {"google.com", "example.org"})


class DohTests(unittest.TestCase):
    def test_lookup_closes_connection_unless_status_is_200(self):
        closed = []

        class Resp:
            def __init__(self, status, body=b""):
                self.status = status
                self._body = body

            def read(self):
                return self._body

            def getheader(self, name, default=""):
                return default

        class Conn:
            def __init__(self, *args, **kwargs):
                self.mode = Conn.mode

            def request(self, *args, **kwargs):
                if self.mode == "boom":
                    raise OSError("boom")

            def getresponse(self):
                if self.mode == "ok":
                    return Resp(200, reply(0))
                return Resp(500)

            def close(self):
                closed.append(self)

        doh = prune.Doh("dns.example", "/dns-query")
        with patch.object(prune.http.client, "HTTPSConnection", Conn), patch.object(prune.time, "sleep"):
            Conn.mode = "http"
            self.assertEqual(doh.lookup("a.example.com")[0], "ERR")
            self.assertEqual(len(closed), 4)
            self.assertIsNone(doh.local.conn)
            closed.clear()
            Conn.mode = "boom"
            self.assertEqual(doh.lookup("a.example.com")[0], "ERR")
            self.assertEqual(len(closed), 4)
            self.assertIsNone(doh.local.conn)
            closed.clear()
            Conn.mode = "ok"
            self.assertEqual(doh.lookup("a.example.com")[0], "OK")
            self.assertEqual(closed, [])
            self.assertIsNotNone(doh.local.conn)

    def test_wire_format(self):
        self.assertEqual(prune.build_query("a.bc")[12:], b"\x01a\x02bc\x00\x00\x01\x00\x01")
        for bad in ("é.com", "a..com", "x" * 64 + ".com"):
            with self.assertRaises(ValueError):
                prune.build_query(bad)
        reply = lambda rcode: b"\x00\x00\x81" + bytes([0x80 | rcode]) + b"\x00" * 8
        self.assertEqual(prune.parse_response(reply(3)), "NX")
        self.assertEqual(prune.parse_response(reply(0)), "OK")
        self.assertEqual(prune.parse_response(reply(2)), "FAIL")
        self.assertEqual(prune.parse_response(b"<html>"), "ERR")

    def test_resolve_all_aborts_on_errors_and_deadline(self):
        names = [f"n{i}.com" for i in range(2000)]
        with self.assertRaises(prune.RefreshAborted):
            prune.resolve_all(names, lambda n: "ERR", 10**12, workers=4)
        with self.assertRaises(prune.RefreshAborted):
            prune.resolve_all(names, lambda n: "FAIL", 10**12, workers=4)
        with self.assertRaises(prune.RefreshAborted):
            prune.resolve_all(names, lambda n: "OK", 0, workers=4)
        self.assertEqual(set(prune.resolve_all(names, lambda n: "NX", 10**12, workers=4).values()), {"NX"})

    def test_sentinel_failure_aborts_before_any_scan(self):
        calls = []

        def broken(name):
            calls.append(name)
            return "NX"  # a resolver answering NXDOMAIN for everything

        psl = prune.PublicSuffixes()
        with self.assertRaises(prune.RefreshAborted):
            prune.refresh_dead({".a.com"}, psl, TODAY, clients=[broken, broken], log=lambda *a: None)
        self.assertEqual(len(calls), 1)

    def test_implausible_nxdomain_rate_aborts(self):
        def query(name):
            return "OK" if name in prune.SENTINEL_ALIVE else "NX"

        entries = {f".d{i}.com" for i in range(2000)}
        with self.assertRaises(prune.RefreshAborted):
            prune.refresh_dead(entries, prune.PublicSuffixes(), TODAY, clients=[query, query], log=lambda *a: None)


class RefreshTests(unittest.TestCase):
    def test_easyprivacy_validated_before_combine(self):
        tracking = {f"track{i}.example.com" for i in range(20)}
        with patch.object(prune, "MIN_EASYPRIVACY", 2), patch.object(prune, "MIN_TIF", 2):
            privacy, malware = prune.combine_guards(tracking, "||easy.example.net^\n||easy2.example.net^\n", "mal.com\nmal2.com\n")
            self.assertIn("easy.example.net", privacy)
            self.assertIn("track0.example.com", privacy)
            self.assertEqual(malware, {"mal.com", "mal2.com"})
            with self.assertRaises(OSError):
                prune.combine_guards(tracking, "", "mal.com\nmal2.com\n")

    def test_failed_refresh_keeps_cached_files(self):
        with tempfile.TemporaryDirectory() as directory:
            data = Path(directory)
            write_data(data, dead=".a.com\t2026-10-01\n", junk=".adscale.de\n")
            for p in data.iterdir():
                p.write_text(p.read_text().replace("2026-11-27", "2026-10-01"))
            before = {p.name: p.read_bytes() for p in data.iterdir()}
            with patch.object(prune, "DATA", data), patch.object(prune.Doh, "lookup", return_value=("ERR", (), ())), \
                 patch.object(prune, "fetch_bytes", side_effect=OSError("offline")), \
                 contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(prune.refresh(today=TODAY), 0)
            self.assertEqual({p.name: p.read_bytes() for p in data.iterdir()}, before)
            self.assertIn("cache kept", out.getvalue())
            self.assertIn("::warning::", out.getvalue())

    def test_dns_refresh_receives_dead_and_junk(self):
        with tempfile.TemporaryDirectory() as directory:
            data = Path(directory)
            write_data(data, dead="gone.com\t2026-11-01\n", junk=".junk.de\n")
            path = data / "cloak.txt"
            path.write_text(path.read_text().replace("2026-11-27", "2026-10-01"))
            captured = {}

            def fake(entries, psl, ranked, local=(), lookup=None, log=print, dead=None, junk=None):
                captured["dead"] = set(dead or {})
                captured["junk"] = set(junk or ())
                return None

            with patch.object(prune, "DATA", data), \
                 patch.object(prune, "refresh_dns_classes", side_effect=fake), \
                 patch.object(prune, "fetch_bytes", side_effect=OSError("offline")), \
                 contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(prune.refresh(today=TODAY), 0)
        self.assertEqual(captured["dead"], {"gone.com"})
        self.assertEqual(captured["junk"], {".junk.de"})

    def test_fresh_cache_skips_network(self):
        with tempfile.TemporaryDirectory() as directory:
            data = Path(directory)
            write_data(data)
            with patch.object(prune, "DATA", data), patch.object(prune.Doh, "lookup", side_effect=AssertionError), \
                 contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(prune.refresh(today=dt.date(2026, 11, 30)), 0)


class MergeIntegrationTests(unittest.TestCase):
    def test_merge_applies_cache_and_keeps_guard(self):
        status = {
            key: {"ok": True, "path": merge.SOURCES / meta["file"], "kind": meta["kind"]}
            for key, meta in merge.SOURCES_META.items()
        }
        with tempfile.TemporaryDirectory() as directory:
            out, data = Path(directory) / "out", Path(directory) / "data"
            data.mkdir()
            base = Path(directory) / "base"
            with patch.object(merge, "fetch_all", return_value=status), patch.object(merge, "OUT", base), \
                 patch.object(merge, "PRUNE_DIR", data), contextlib.redirect_stdout(io.StringIO()), \
                 contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(merge.main(), 0)
            base_lines = set((base / "block.list").read_text().splitlines())
            victims = sorted(
                l for l in base_lines
                if l.startswith(".") and not prune.is_kept(l, LOCAL) and not prune.ad_parent_protected(l)
            )[:3]
            exact = sorted(
                l for l in base_lines
                if not l.startswith(("#", ".")) and not prune.is_kept(l, LOCAL) and not prune.ad_parent_protected(l)
            )[:2]
            guarded = sorted(l for l in base_lines if prune.KEEP_RE.search(l))
            self.assertTrue(guarded)
            dead = "".join(f"{v}\t2026-11-01\n" for v in victims[:2]) + "".join(f"{v}\t2026-11-01\n" for v in guarded)
            write_data(data, dead=dead, junk="".join(l + "\n" for l in [victims[2]] + exact + guarded))
            with patch.object(merge, "fetch_all", return_value=status), patch.object(merge, "OUT", out), \
                 patch.object(merge, "PRUNE_DIR", data), contextlib.redirect_stdout(io.StringIO()), \
                 contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(merge.main(), 0)
            lines = set((out / "block.list").read_text().splitlines())
            for entry in victims + exact:
                self.assertNotIn(entry, lines)
            for entry in guarded:
                self.assertIn(entry, lines)
            for entry in merge.LOCAL_SUFFIX_HOSTS | merge.LOCAL_EXACT_HOSTS:
                self.assertIn(entry, lines)
            self.assertEqual(len(base_lines) - len(lines), len(victims) + len(exact))
            self.assertEqual((out / "dns-block-ruleset.list").read_text().splitlines()[3:],
                             (base / "dns-block-ruleset.list").read_text().splitlines()[3:])


if __name__ == "__main__":
    unittest.main(verbosity=2)
