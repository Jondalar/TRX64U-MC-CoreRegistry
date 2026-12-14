import unittest

import urlrule

U = "https://github.com/owner/repo/releases/download/v1/core.cor"


class UrlRuleTest(unittest.TestCase):
    def test_s4_release_asset_passes(self):
        self.assertEqual(urlrule.check(U), [])
        self.assertEqual(urlrule.check("https://github.com/o/r/releases/download/v1/h.txu", "host"), [])

    def test_d5_any_repository_is_accepted(self):
        for u in (U.replace("owner/repo", "someone/else"), U.replace("owner/repo", "trx64-mc/other.core_x")):
            self.assertEqual(urlrule.check(u), [], u)

    def test_d5_cfw_query_and_foreign_host_refused_whatever_the_repository(self):
        for u in (U.replace("core.cor", "core.cfw"), U.replace("owner/repo", "x/y").replace("core.cor", "fw.UE2"),
                  U + "?raw=1", U.replace("github.com", "gitlab.com"), U.replace("github.com", "objects.githubusercontent.com"),
                  U.replace("github.com", "github.com.evil.example")):
            self.assertNotEqual(urlrule.check(u), [], u)

    def test_s4_not_a_release_asset_refused(self):
        for u in ("https://github.com/owner/repo/raw/main/core.cor",
                  "https://github.com/owner/repo/archive/v1.zip",
                  "https://raw.githubusercontent.com/owner/repo/main/core.cor",
                  "http://github.com/owner/repo/releases/download/v1/core.cor",
                  "https://github.com.evil.com/owner/repo/releases/download/v1/core.cor",
                  "https://user@github.com/owner/repo/releases/download/v1/core.cor",
                  "https://github.com/owner/repo/releases/download/v1/core.cor?x=1",
                  "https://github.com/owner/repo/releases/download/v1/../core.cor",
                  "https://github.com/owner/repo/releases/latest/download/core.cor",
                  "ftp://example.org/core.cor", ""):
            self.assertNotEqual(urlrule.check(u), [], u)

    def test_whole_url_must_match_no_whitespace_or_control_characters(self):
        for u in (U + "\n", U + " ", " " + U, U + "\t", U.replace("core", "co re"), U.replace("v1", "v\n1"),
                  U.replace("owner/repo", "own.er/repo"), U.replace("owner/repo", "owner/.."), U.replace("owner/repo", "-/repo"),
                  U.replace("/v1/", "/a/b/"), U + "#x", U.replace("/v1/", "/../")):
            self.assertNotEqual(urlrule.check(u), [], repr(u))
        self.assertEqual(urlrule.check(U.replace("owner/repo", "o-w/re.po_x").replace("/v1/", "/v1.0+b~2/")), [])

    def test_s4_cfw_and_ue2_refused(self):
        for n in ("fw.cfw", "fw.CFW", "fw.ue2", "fw.UE2"):
            e = urlrule.check("https://github.com/owner/repo/releases/download/v1/" + n)
            self.assertIn("not in the registry", e[0], n)

    def test_kind_decides_the_extension(self):
        self.assertNotEqual(urlrule.check("https://github.com/o/r/releases/download/v1/x.bin"), [])
        self.assertNotEqual(urlrule.check(U, "host"), [])


if __name__ == "__main__":
    unittest.main()
