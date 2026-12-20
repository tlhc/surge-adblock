import unittest

import extract_vendor_domains as ev


class ExtractVendorDomainsTests(unittest.TestCase):
    def test_keeps_roots_and_ai_vendor_subdomains(self):
        entries = [
            ".doubleclick.net",
            ".a8track.boost-station.jp",
            ".collector.github.com",
            ".smetrics.example.co.uk",
            ".tracker-host.org",
            ".ahdohpiechei.com",
            "ali-bj-pcdn-08.biliapi.net",
        ]
        out = ev.ExtractVendorDomains(entries)
        self.assertIn("doubleclick.net", out)
        self.assertIn("tracker-host.org", out)
        self.assertNotIn("boost-station.jp", out)
        self.assertNotIn("a8track.boost-station.jp", out)
        self.assertIn("collector.github.com", out)
        self.assertNotIn("example.co.uk", out)
        self.assertNotIn("smetrics.example.co.uk", out)
        self.assertNotIn("ahdohpiechei.com", out)
        self.assertNotIn("ali-bj-pcdn-08.biliapi.net", out)
        self.assertNotIn("biliapi.net", out)
        self.assertTrue(ev.AI_TRACKER_HOSTS <= out)


if __name__ == "__main__":
    unittest.main()
