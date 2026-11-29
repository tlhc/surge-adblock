import contextlib
import datetime as dt
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import merge


class MergeTests(unittest.TestCase):
    def test_exact_domainset_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "set.list"
            path.write_text("play.kakao.com\n.kakao.net\n")
            lines = merge.to_domainset_lines(merge.fold_suffixes(merge.parse_hosts(path, "domainset")))
        self.assertEqual(lines, [".kakao.net", "play.kakao.com"])

    def test_typed_exact_domain(self):
        self.assertEqual(merge.line_to_host("DOMAIN,play.kakao.com", "ruleset"), "play.kakao.com")

    def test_suffix_folding(self):
        self.assertEqual(
            merge.fold_suffixes({".doubleclick.net", ".googleads.g.doubleclick.net", "doubleclick.net"}),
            {".doubleclick.net"},
        )

    def test_pcdn_suffix_domainset_form(self):
        self.assertEqual(
            merge.LOCAL_SUFFIX_HOSTS,
            {
                ".ahdohpiechei.com",
                ".mcdn.bilivideo.cn",
                ".mcdn.bilivideo.com",
                ".szbdyd.com",
                ".mountaintoys.cn",
            },
        )
        for entry in merge.LOCAL_SUFFIX_HOSTS:
            host = entry[1:]
            self.assertEqual(merge.line_to_host(f"DOMAIN-SUFFIX,{host}", "domainset"), entry)
            self.assertNotIn("*", entry)
            self.assertNotIn("biliapi.net", entry)
        self.assertEqual(
            merge.fold_suffixes({".mcdn.bilivideo.cn", ".a.mcdn.bilivideo.cn", "mcdn.bilivideo.cn"}),
            {".mcdn.bilivideo.cn"},
        )
        self.assertIsNone(merge.line_to_host("*pcdn*.biliapi.net", "plain_hosts"))
        self.assertIsNone(merge.line_to_host("DOMAIN-WILDCARD,*pcdn*.biliapi.net,REJECT", "domainset"))
        kept, removed = merge.drop_short_roots(merge.fold_suffixes(merge.LOCAL_SUFFIX_HOSTS))
        self.assertEqual(kept, set(merge.LOCAL_SUFFIX_HOSTS))
        self.assertEqual(removed, set())

    def test_pcdn_exact_hosts(self):
        self.assertEqual(
            merge.LOCAL_EXACT_HOSTS,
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
            },
        )
        rejected = {
            "api.biliapi.net",
            "app.biliapi.net",
            "grpc.biliapi.net",
            "mcdn-data.biliapi.net",
            "ali-web-player-tracker.biliapi.net",
            "hw-v2-web-player-tracker.biliapi.net",
            "hw-web-player-tracker.biliapi.net",
            "ks-sh-tracker-02.biliapi.net",
            "ali-bj-pcdn-99.biliapi.net",
            "hw-sh-pcdn-99.biliapi.net",
            "biliapi.net",
        }
        for host in merge.LOCAL_EXACT_HOSTS:
            self.assertEqual(merge.line_to_host(f"DOMAIN,{host}", "domainset"), host)
            self.assertRegex(host, r"^(?:ali-bj-pcdn|hw-sh-pcdn)-[0-9]+\.biliapi\.net$")
            self.assertNotIn("." + host, merge.LOCAL_SUFFIX_HOSTS)
        self.assertTrue(rejected.isdisjoint(merge.LOCAL_EXACT_HOSTS))
        kept, removed = merge.drop_short_roots(
            merge.fold_suffixes(set(merge.LOCAL_SUFFIX_HOSTS) | set(merge.LOCAL_EXACT_HOSTS))
        )
        self.assertEqual(kept, set(merge.LOCAL_SUFFIX_HOSTS) | set(merge.LOCAL_EXACT_HOSTS))
        self.assertEqual(removed, set())

    def test_exact_parent_keeps_child(self):
        self.assertEqual(
            merge.fold_suffixes({"sentry.io", ".o33249.ingest.sentry.io"}),
            {"sentry.io", ".o33249.ingest.sentry.io"},
        )

    def test_short_root_filter(self):
        self.assertEqual(merge.drop_short_roots({".ad.com", ".doubleclick.net"}),
                         ({".doubleclick.net"}, {".ad.com"}))
        for name in ("pay.com", "update.com", "tracker.com", "track.net"):
            self.assertIn(name, merge.SHORT_ROOT_DENY)
        kept, removed = merge.drop_short_roots(
            {".pay.com", ".update.com", ".tracker.com", ".track.net", ".adpay.com", ".clearing-update.com", ".17track.net"}
        )
        self.assertEqual(removed, {".pay.com", ".update.com", ".tracker.com", ".track.net"})
        self.assertEqual(kept, {".adpay.com", ".clearing-update.com", ".17track.net"})
        folded = merge.fold_suffixes({".pay.com", ".api.pay.com", "pay.com"})
        kept, removed = merge.drop_short_roots(folded)
        self.assertEqual(folded, {".pay.com"})
        self.assertEqual(kept, set())
        self.assertEqual(removed, {".pay.com"})

    def test_short_roots_removed_before_fold(self):
        loaded = {key: set() for key in merge.BLOCK_SOURCES}
        loaded["anti_ad"] = {
            ".ad.page",
            ".cdn.ad.page",
            ".stat.pl",
            "s4.hit.stat.pl",
            ".analytics.com",
            ".google.analytics.com",
            ".doubleclick.net",
        }
        hosts, _, removed = merge.build_block_set(loaded)
        self.assertEqual(removed, {".ad.page", ".stat.pl", ".analytics.com"})
        for entry in (".cdn.ad.page", "s4.hit.stat.pl", ".google.analytics.com", ".doubleclick.net"):
            self.assertIn(entry, hosts)
        for name in ("ad.page", "stat.pl", "analytics.com"):
            self.assertNotIn(name, hosts)
            self.assertNotIn("." + name, hosts)

    def test_player_license_endpoints_excluded(self):
        for name in ("license.vod2.myqcloud.com", "vpp-license-proxy.aliyuncs.com"):
            self.assertIn(name, merge.SERVICE_EXACT_DENY)
            self.assertTrue(merge.service_excluded(name))
            self.assertTrue(merge.service_excluded("." + name))
            self.assertFalse(merge.service_excluded("cdn." + name))
        loaded = {key: set() for key in merge.BLOCK_SOURCES}
        loaded["onehosts_lite"] = {
            ".license.vod2.myqcloud.com",
            ".vpp-license-proxy.aliyuncs.com",
            ".cdn.license.vod2.myqcloud.com",
            ".ads.example.com",
        }
        hosts, removed, _ = merge.build_block_set(loaded)
        self.assertIn(".ads.example.com", hosts)
        self.assertIn(".cdn.license.vod2.myqcloud.com", hosts)
        self.assertNotIn(".license.vod2.myqcloud.com", hosts)
        self.assertNotIn(".vpp-license-proxy.aliyuncs.com", hosts)
        self.assertIn(".license.vod2.myqcloud.com", removed)
        self.assertIn(".vpp-license-proxy.aliyuncs.com", removed)

    def test_advertising_lite_drops_non_cn_exact(self):
        hosts = {
            ".doubleclick.net",
            "proofpoint.com",
            "37signals.com",
            "bufferapp.com",
            "91mobiles.com",
            "axept.io",
            "avis-verifies.com",
            "autopilothq.com",
            "hccwwz.cn",
            "baidu-ads.com",
            "360yield.com",
            ".example.cn",
            "s4.hit.stat.pl",
        }
        self.assertEqual(
            merge.filter_advertising_lite(hosts),
            {".doubleclick.net", "hccwwz.cn", "baidu-ads.com", "360yield.com", ".example.cn"},
        )
        self.assertTrue(merge.cn_related("hccwwz.cn"))
        self.assertTrue(merge.cn_related("baidu-ads.com"))
        self.assertTrue(merge.cn_related(".qq.com"))
        self.assertFalse(merge.cn_related("proofpoint.com"))
        parsed = merge.parse_hosts(merge.SOURCES / "bm7_advertising_lite_domain.list", "domainset")
        filtered = merge.filter_advertising_lite(parsed)
        for host in (
            "proofpoint.com",
            "37signals.com",
            "bufferapp.com",
            "91mobiles.com",
            "axept.io",
            "avis-verifies.com",
            "autopilothq.com",
        ):
            self.assertIn(host, parsed)
            self.assertNotIn(host, filtered)
        self.assertIn(".doubleclick.net", filtered)
        self.assertNotIn("s4.hit.stat.pl", filtered)
        self.assertTrue(any(not host.startswith(".") and merge.cn_related(host) for host in filtered))
        self.assertTrue(all(host in filtered for host in parsed if host.startswith(".") or merge.cn_related(host)))
        self.assertTrue(all(
            host not in filtered for host in parsed if not host.startswith(".") and not merge.cn_related(host)
        ))

    def test_source_header_dates(self):
        samples = (
            ("last-modified", "# Last modified: 28 Nov 2026 23:24 UTC\n.example.com\n", dt.date(2026, 11, 28)),
            ("updated", "# UPDATED: 2025-12-08 02:03:36\nproofpoint.com\n", dt.date(2025, 12, 8)),
            ("iso", "! Last modified: 2026-09-03T12:23:55.742Z\n||a.com^\n", dt.date(2026, 9, 3)),
            ("iso-basic", "#VER=20261129074952\n.a.com\n", dt.date(2026, 11, 29)),
            ("none", ".example.com\n", None),
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, text, expected in samples:
                with self.subTest(header=name):
                    path = root / f"{name}.txt"
                    path.write_text(text)
                    self.assertEqual(merge.source_header_date(path), expected)
        for path in sorted(p for p in merge.SOURCES.iterdir() if p.is_file()):
            found = merge.source_header_date(path)
            if found is not None:
                self.assertIsInstance(found, dt.date)

    def test_stale_source_warning(self):
        today = dt.date(2026, 11, 29)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fresh = root / "fresh.txt"
            edge = root / "edge.txt"
            stale = root / "stale.txt"
            iso = root / "iso.txt"
            nodate = root / "nodate.txt"
            fresh.write_text("# Last modified: 28 Nov 2026 23:24 UTC\n.example.com\n")
            edge.write_text("# UPDATED: 2026-10-30 00:00:00\n.example.com\n")
            stale.write_text("# UPDATED: 2025-12-08 02:03:36\nproofpoint.com\n")
            iso.write_text("! Last modified: 2026-09-03T12:23:55.742Z\n||a.com^\n")
            nodate.write_text(".example.com\n")
            self.assertEqual((today - dt.date(2026, 10, 30)).days, 30)
            status = {
                "fresh": {"ok": True, "path": fresh, "label": "fresh list"},
                "edge": {"ok": True, "path": edge, "label": "edge list"},
                "stale": {"ok": True, "path": stale, "label": "BM7 AdvertisingLite_Domain"},
                "iso": {"ok": True, "path": iso, "label": "1Hosts Lite"},
                "nodate": {"ok": True, "path": nodate, "label": "no date"},
                "missing": {"ok": False, "path": None, "label": "missing"},
            }
            summary = root / "summary.md"
            with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}):
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    notes = merge.warn_stale_sources(status, today)
            text = err.getvalue()
            self.assertEqual(notes, [
                "::warning::BM7 AdvertisingLite_Domain is 356 days old (2025-12-08)",
                "::warning::1Hosts Lite is 87 days old (2026-09-03)",
            ])
            self.assertEqual(text, "\n".join(notes) + "\n")
            self.assertEqual(summary.read_text(), "\n".join(notes) + "\n\n")
            self.assertNotIn("fresh list", text)
            self.assertNotIn("edge list", text)
            self.assertNotIn("no date", text)

    def test_service_exclusions_keep_specific_hosts(self):
        hosts = {
            ".wxs.qq.com",
            "wxs.qq.com",
            ".wxsnsdy.wxs.qq.com",
            ".wximg.wxs.qq.com",
            ".wxsmw.wxs.qq.com",
            ".wxsnsdythumb.wxs.qq.com",
            ".wxsnsdy.tc.qq.com",
            ".wxsnsdy.video.qq.com",
            ".wxsnsad.tc.qq.com",
            ".szlong.weixin.qq.com",
            ".aedns.weixin.qq.com",
            ".obs.cn-north-1.myhuaweicloud.com",
            ".alibabagroup.obs.cn-north-1.myhuaweicloud.com",
            ".gvt2.com",
            ".beacons.gvt2.com",
            ".kwai.com",
            ".www.kwai.com",
            ".api.kwai.com",
            ".g-api.kwai.com",
            ".cdn.kwai.com",
            ".m.kwai.com",
            ".h5.kwai.com",
            ".az1-app.kwai.com",
            ".az1-m-shop.kwai.com",
            ".az1-m-wallet.kwai.com",
            ".az1-m-live.kwai.com",
            ".az1-m-game.kwai.com",
            ".h5-ad-intl.kwai.com",
            ".gdfp.kwai.com",
            ".og-rta.kwai.com",
            ".kwaiedm.kwai.com",
            ".k-ad.region.kwai.com",
            ".incentive.kwai.com",
            ".az1-incentive.kwai.com",
            ".nsp-appgallery-cmsimg3az-drcn.obs.cn-north-2.myhuaweicloud.com",
            ".game.bilibili.com",
            ".cm.game.bilibili.com",
            ".bilibili.cn",
            ".img2.360buyimg.com",
            ".cdn.img2.360buyimg.com",
            ".static-alias-1.360buyimg.com",
            ".gia.jd.com",
            ".img-x.jd.com",
            ".ads.img-x.jd.com",
            ".im-x.jd.com",
            ".chat1.jd.com",
            ".kepler.jd.com",
            ".janapi.jd.com",
            ".mapi.m.jd.com",
            ".policy.jd.com",
            ".dns.jd.com",
            ".apiinit.amap.com",
            ".apsrgeo.amap.com",
            ".graph.instagram.com",
            ".graph-fallback.instagram.com",
            ".r2.sn-gxuo03g-3c2l.googlevideo.com",
            ".r5.sn-q4flrner.googlevideo.com",
            ".syndication.twitter.com",
            ".syndication.x.com",
            "widgets.twimg.com",
            ".widgets.twimg.com",
            ".simg.sinajs.cn",
            ".widget.weibo.com",
            ".dns.weibo.cn",
            ".ads-i1.xhscdn.com",
            ".ahdohpiechei.com",
            "ali-bj-pcdn-08.biliapi.net",
            ".pay.com",
            ".api.pay.com",
        }
        kept, removed = merge.drop_service_hosts(hosts)
        for entry in (
            ".wxs.qq.com",
            "wxs.qq.com",
            ".wxsnsdy.wxs.qq.com",
            ".wximg.wxs.qq.com",
            ".wxsmw.wxs.qq.com",
            ".wxsnsdythumb.wxs.qq.com",
            ".wxsnsdy.tc.qq.com",
            ".wxsnsdy.video.qq.com",
            ".szlong.weixin.qq.com",
            ".aedns.weixin.qq.com",
            ".obs.cn-north-1.myhuaweicloud.com",
            ".gvt2.com",
            ".kwai.com",
            ".www.kwai.com",
            ".api.kwai.com",
            ".g-api.kwai.com",
            ".cdn.kwai.com",
            ".m.kwai.com",
            ".h5.kwai.com",
            ".az1-app.kwai.com",
            ".az1-m-shop.kwai.com",
            ".az1-m-wallet.kwai.com",
            ".az1-m-live.kwai.com",
            ".az1-m-game.kwai.com",
            ".nsp-appgallery-cmsimg3az-drcn.obs.cn-north-2.myhuaweicloud.com",
            ".game.bilibili.com",
            ".bilibili.cn",
            ".img2.360buyimg.com",
            ".static-alias-1.360buyimg.com",
            ".gia.jd.com",
            ".img-x.jd.com",
            ".chat1.jd.com",
            ".kepler.jd.com",
            ".janapi.jd.com",
            ".mapi.m.jd.com",
            ".policy.jd.com",
            ".apiinit.amap.com",
            ".apsrgeo.amap.com",
            ".graph.instagram.com",
            ".graph-fallback.instagram.com",
            ".r2.sn-gxuo03g-3c2l.googlevideo.com",
            ".r5.sn-q4flrner.googlevideo.com",
            ".syndication.twitter.com",
            ".syndication.x.com",
            "widgets.twimg.com",
            ".widgets.twimg.com",
            ".simg.sinajs.cn",
            ".widget.weibo.com",
        ):
            self.assertIn(entry, removed)
            self.assertNotIn(entry, kept)
        for entry in (
            ".wxsnsad.tc.qq.com",
            ".alibabagroup.obs.cn-north-1.myhuaweicloud.com",
            ".beacons.gvt2.com",
            ".h5-ad-intl.kwai.com",
            ".gdfp.kwai.com",
            ".og-rta.kwai.com",
            ".kwaiedm.kwai.com",
            ".k-ad.region.kwai.com",
            ".incentive.kwai.com",
            ".az1-incentive.kwai.com",
            ".cm.game.bilibili.com",
            ".cdn.img2.360buyimg.com",
            ".ads.img-x.jd.com",
            ".im-x.jd.com",
            ".dns.jd.com",
            ".dns.weibo.cn",
            ".ads-i1.xhscdn.com",
            ".ahdohpiechei.com",
            "ali-bj-pcdn-08.biliapi.net",
            ".pay.com",
            ".api.pay.com",
        ):
            self.assertIn(entry, kept)
            self.assertNotIn(entry, removed)
        self.assertFalse(merge.service_excluded(".wxsnsad.tc.qq.com"))
        self.assertFalse(merge.service_excluded("ali-bj-pcdn-08.biliapi.net"))
        self.assertFalse(merge.service_excluded(".ahdohpiechei.com"))
        self.assertFalse(merge.service_excluded(".im-x.jd.com"))
        self.assertFalse(merge.service_excluded(".dns.jd.com"))
        self.assertFalse(merge.service_excluded(".dns.weibo.cn"))
        self.assertFalse(merge.service_excluded(".ads.img-x.jd.com"))
        self.assertFalse(merge.service_excluded(".cdn.img2.360buyimg.com"))
        self.assertTrue(merge.service_excluded(".wxa.wxs.qq.com"))
        self.assertTrue(merge.service_excluded("widgets.twimg.com"))
        for name in (
            "img2.360buyimg.com",
            "static-alias-1.360buyimg.com",
            "gia.jd.com",
            "img-x.jd.com",
            "chat1.jd.com",
            "kepler.jd.com",
            "janapi.jd.com",
            "mapi.m.jd.com",
            "policy.jd.com",
            "apiinit.amap.com",
            "apsrgeo.amap.com",
            "graph.instagram.com",
            "graph-fallback.instagram.com",
            "r2.sn-gxuo03g-3c2l.googlevideo.com",
            "r5.sn-q4flrner.googlevideo.com",
            "syndication.twitter.com",
            "syndication.x.com",
            "widgets.twimg.com",
            "simg.sinajs.cn",
            "widget.weibo.com",
        ):
            self.assertIn(name, merge.SERVICE_EXACT_DENY)
            self.assertNotIn(name, merge.SERVICE_TREE_DENY)
            self.assertTrue(merge.service_excluded(name))
            self.assertTrue(merge.service_excluded("." + name))
            self.assertFalse(merge.service_excluded("cdn." + name))
        folded = merge.fold_suffixes(kept)
        self.assertIn(".wxsnsad.tc.qq.com", folded)
        self.assertIn(".alibabagroup.obs.cn-north-1.myhuaweicloud.com", folded)
        self.assertIn(".beacons.gvt2.com", folded)
        self.assertIn(".h5-ad-intl.kwai.com", folded)
        self.assertIn(".cm.game.bilibili.com", folded)
        self.assertIn(".cdn.img2.360buyimg.com", folded)
        self.assertIn(".ads.img-x.jd.com", folded)
        self.assertIn(".im-x.jd.com", folded)
        self.assertIn(".dns.jd.com", folded)
        self.assertIn(".dns.weibo.cn", folded)
        self.assertIn(".ahdohpiechei.com", folded)
        self.assertIn("ali-bj-pcdn-08.biliapi.net", folded)

    def test_bytedance_sdk_hosts_keep_ad_hosts(self):
        for name in ("is.snssdk.com", "log-klink.zijieapi.com", "tnc0-alisc1.zijieapi.com", "dig.bdurl.net"):
            self.assertIn(name, merge.BYTEDANCE_SDK_EXACT_DENY)
            self.assertTrue(merge.service_excluded("." + name))
        for name in (
            ".pangolin.snssdk.com",
            ".ad.zijieapi.com",
            ".ads3-normal.zijieapi.com",
            ".log-api.pangolin-sdk-toutiao.com",
            ".pglstatp-toutiao.com",
            ".i.snssdk.com",
            ".dm.bytedance.com",
            ".x.log.snssdk.com",
        ):
            self.assertFalse(merge.service_excluded(name))

    def test_hagezi_wildcard_source(self):
        self.assertEqual(merge.line_to_host("doubleclick.net", "plain_hosts"), ".doubleclick.net")

    def test_domainset_reference_is_not_a_host(self):
        self.assertIsNone(merge.line_to_host("DOMAIN-SET,ads.list", "ruleset"))

    def test_full_merge(self):
        status = {
            key: {"ok": True, "path": merge.SOURCES / meta["file"], "kind": meta["kind"]}
            for key, meta in merge.SOURCES_META.items()
        }
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(merge, "fetch_all", return_value=status), patch.object(merge, "OUT", Path(directory)), \
                 patch.object(merge, "PRUNE_DIR", Path(directory) / "no-prune"):
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(merge.main(), 0)
            block_text = (Path(directory) / "block.list").read_text()
            lines = set(block_text.splitlines())
            self.assertIn("# Local suffix entries: " + ", ".join(sorted(merge.LOCAL_SUFFIX_HOSTS)), lines)
            for entry in merge.LOCAL_SUFFIX_HOSTS:
                self.assertIn(entry, lines)
            self.assertIn("# Local exact entries: " + ", ".join(sorted(merge.LOCAL_EXACT_HOSTS)), lines)
            for host in merge.LOCAL_EXACT_HOSTS:
                self.assertIn(host, lines)
                self.assertNotIn("." + host, lines)
            for absent in (
                ".biliapi.net",
                "biliapi.net",
                ".bilivideo.com",
                ".bilivideo.cn",
                "bilivideo.com",
                "bilivideo.cn",
                "api.biliapi.net",
                "app.biliapi.net",
                "grpc.biliapi.net",
                "mcdn-data.biliapi.net",
                "ali-web-player-tracker.biliapi.net",
                "hw-v2-web-player-tracker.biliapi.net",
                "hw-web-player-tracker.biliapi.net",
                "ks-sh-tracker-02.biliapi.net",
                "ali-bj-pcdn-99.biliapi.net",
                "hw-sh-pcdn-99.biliapi.net",
                "qrstuvwxyzab.com",
                ".qrstuvwxyzab.com",
                ".bilivideo.com",
                ".bilivideo.cn",
            ):
                self.assertNotIn(absent, lines)
            self.assertIn(".ahdohpiechei.com", lines)
            for name in merge.SERVICE_EXACT_DENY | merge.SERVICE_TREE_DENY | {"pay.com", "update.com", "tracker.com", "track.net"}:
                self.assertNotIn("." + name, lines)
                self.assertNotIn(name, lines)
            for entry in (
                ".wxa.wxs.qq.com",
                ".wximg.wxs.qq.com",
                ".wxsmw.wxs.qq.com",
                ".wxsnsdy.wxs.qq.com",
                ".wxsnsdythumb.wxs.qq.com",
                ".www.kwai.com",
                ".api.kwai.com",
                ".g-api.kwai.com",
                ".cdn.kwai.com",
                ".m.kwai.com",
                ".h5.kwai.com",
                ".az1-app.kwai.com",
                ".az2-app.kwai.com",
                ".az3-app.kwai.com",
                ".az1-m-shop.kwai.com",
                ".az2-m-wallet.kwai.com",
                ".az3-m-live.kwai.com",
                ".az1-m-game.kwai.com",
                ".game.kwai.com",
                ".region.kwai.com",
                ".nsp-appgallery-cmsimg3az-drcn.obs.cn-north-2.myhuaweicloud.com",
            ):
                self.assertNotIn(entry, lines)
            for entry in (
                ".wxsnsad.tc.qq.com",
                ".alibabagroup.obs.cn-north-1.myhuaweicloud.com",
                ".beacons.gvt2.com",
                ".h5-ad-intl.kwai.com",
                ".gdfp.kwai.com",
                ".og-rta.kwai.com",
                ".kwaiedm.kwai.com",
                ".k-ad.region.kwai.com",
                ".incentive.kwai.com",
                ".az1-incentive.kwai.com",
                ".az2-incentive.kwai.com",
                ".az3-incentive.kwai.com",
                ".cm.game.bilibili.com",
                ".im-x.jd.com",
                ".dns.jd.com",
                ".dns.weibo.cn",
                ".ads-i1.xhscdn.com",
                ".ads-static.xhscdn.com",
                ".addata.jd.com",
                ".ads.union.jd.com",
                ".optimus-ads.amap.com",
                ".ads.twitter.com",
                ".ads.x.com",
                ".ad.weibo.com",
                ".cdn.ad.page",
                ".google.analytics.com",
            ):
                self.assertIn(entry, lines)
            for host in (
                "proofpoint.com",
                "37signals.com",
                "bufferapp.com",
                "91mobiles.com",
                "axept.io",
                "avis-verifies.com",
                "autopilothq.com",
                "ad.page",
                "analytics.com",
                "stat.pl",
            ):
                self.assertNotIn(host, lines)
                self.assertNotIn("." + host, lines)
            functional = {
                "img2.360buyimg.com",
                "static-alias-1.360buyimg.com",
                "gia.jd.com",
                "img-x.jd.com",
                "chat1.jd.com",
                "kepler.jd.com",
                "janapi.jd.com",
                "mapi.m.jd.com",
                "policy.jd.com",
                "apiinit.amap.com",
                "apsrgeo.amap.com",
                "graph.instagram.com",
                "graph-fallback.instagram.com",
                "r2.sn-gxuo03g-3c2l.googlevideo.com",
                "r5.sn-q4flrner.googlevideo.com",
                "syndication.twitter.com",
                "syndication.x.com",
                "widgets.twimg.com",
                "simg.sinajs.cn",
                "widget.weibo.com",
            }
            for name in functional:
                self.assertNotIn(name, lines)
                self.assertNotIn("." + name, lines)
            folded = merge.fold_suffixes({".ahdohpiechei.com", ".2026608071.ahdohpiechei.com", "2026608071.ahdohpiechei.com"})
            self.assertEqual(folded, {".ahdohpiechei.com"})
            dnsRules = set((Path(directory) / "dns-block-ruleset.list").read_text().splitlines())
            for rule in ("DOMAIN-SUFFIX,dns.google", "IP-CIDR,1.1.1.1/32,no-resolve", "DOMAIN-SUFFIX,dns.weixin.qq.com"):
                with self.subTest(dnsRule=rule):
                    self.assertIn(rule, dnsRules)
            self.assertNotIn(".dns.google", lines)
            self.assertNotIn("DOMAIN,dns.weixin.qq.com", dnsRules)
            self.assertFalse((Path(directory) / "patch-ruleset.list").exists())

        for host in ("safebrowsing.googleapis.com", "safebrowsing.urlsec.qq.com"):
            with self.subTest(protected=host):
                self.assertFalse(any(host == line or (line.startswith(".") and
                    (host == line[1:] or host.endswith(line))) for line in lines))
        kind_by_file = {meta["file"]: meta["kind"] for meta in merge.SOURCES_META.values()}
        for sourceFile in ("geekdada_tracking_protection_filter.txt", "onehosts_lite_adblock.txt", "hagezi_normal_onlydomains.txt", "hagezi_popupads_onlydomains.txt", "bm7_advertising_lite_domain.list"):
            with self.subTest(source=sourceFile):
                missing = []
                kind = kind_by_file[sourceFile]
                for entry in (merge.SOURCES / sourceFile).read_text().splitlines():
                    if sourceFile == "onehosts_lite_adblock.txt":
                        stripped = entry.strip().lower()
                        if stripped and not entry.startswith(("!", "#")) and stripped != "[adblock plus]":
                            self.assertTrue(stripped.startswith("||") and stripped.endswith("^"), stripped)
                    parsed = merge.line_to_host(entry, kind)
                    if not parsed:
                        continue
                    suffix = parsed.startswith(".")
                    host = parsed[1:] if suffix else parsed
                    if sourceFile == "bm7_advertising_lite_domain.list" and not suffix and not merge.cn_related(host):
                        self.assertNotIn(parsed, lines)
                        continue
                    # parents includes host, so a suffix source requires "." + host or a suffix ancestor.
                    parents = {".".join(host.split(".")[i:]) for i in range(len(host.split(".")) - 1)}
                    if merge.service_excluded(host) or parents & merge.SHORT_ROOT_DENY or parents & {"safebrowsing.googleapis.com", "safebrowsing.urlsec.qq.com"}:
                        continue
                    covered = any("." + parent in lines for parent in parents)
                    if not suffix:
                        covered = covered or host in lines
                    if not covered:
                        missing.append(parsed)
                self.assertEqual(len(missing), 0, f"Source entries missing: {missing[:5]}")
        with self.subTest(advertising="doubleclick.net"):
            self.assertIn(".doubleclick.net", lines)


if __name__ == "__main__":
    unittest.main(verbosity=2)
