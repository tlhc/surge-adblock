import tempfile
import unittest
from pathlib import Path
import merge


class DnsSourcesTests(unittest.TestCase):
    def test_dns_rule_fixtures(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ipv4 = root / "ips.txt"
            ipv4.write_text("# comment\n1.1.1.1\n8.8.8.8\n")
            self.assertEqual(
                merge.ParseDnsRules(ipv4, "ipv4"),
                ["IP-CIDR,1.1.1.1/32,no-resolve", "IP-CIDR,8.8.8.8/32,no-resolve"],
            )
            self.assertTrue(merge.SourceIsValid(ipv4, "ipv4"))
            httpdns = root / "dns.list"
            httpdns.write_text(
                "# UPDATED: 2026-01-01 00:00:00\n"
                "DOMAIN,dns.weixin.qq.com\n"
                "DOMAIN-SUFFIX,dns.alidns.com\n"
                "IP-CIDR,1.2.3.0/24,no-resolve\n"
                "IP-CIDR6,2001:db8::/32,no-resolve\n"
            )
            self.assertEqual(
                merge.ParseDnsRules(httpdns, "httpdns"),
                [
                    "DOMAIN,dns.weixin.qq.com",
                    "DOMAIN-SUFFIX,dns.alidns.com",
                    "IP-CIDR,1.2.3.0/24,no-resolve",
                    "IP-CIDR6,2001:db8::/32,no-resolve",
                ],
            )
            self.assertTrue(merge.SourceIsValid(httpdns, "httpdns"))

    def test_live_dns_sources_are_nonempty_and_typed(self):
        ipv4 = merge.ParseDnsRules(merge.SOURCES / "hagezi_doh_ipv4.txt", "ipv4")
        self.assertGreaterEqual(len(ipv4), 100)
        self.assertTrue(all(rule.startswith("IP-CIDR,") and rule.endswith("/32,no-resolve") for rule in ipv4))
        self.assertTrue(merge.SourceIsValid(merge.SOURCES / "hagezi_doh_ipv4.txt", "ipv4"))
        httpdns = merge.ParseDnsRules(merge.SOURCES / "bm7_httpdns.list", "httpdns")
        self.assertGreaterEqual(len(httpdns), 10)
        self.assertTrue(merge.SourceIsValid(merge.SOURCES / "bm7_httpdns.list", "httpdns"))
        for rule in httpdns:
            self.assertIn(rule.split(",", 1)[0], {"DOMAIN", "DOMAIN-SUFFIX", "IP-CIDR", "IP-CIDR6"}, rule)

    def test_invalid_dns_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'bad.txt'
            for kind, data in [('ipv4', '999.1.1.1'), ('httpdns', 'DOMAIN,example.com\nFINAL,DIRECT')]:
                with self.subTest(kind=kind):
                    path.write_text(data)
                    self.assertFalse(merge.SourceIsValid(path, kind))
