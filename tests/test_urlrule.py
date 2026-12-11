import unittest

import urlrule

U = "https://github.com/owner/repo/releases/download/v1/core.cor"


class UrlRuleTest(unittest.TestCase):
    def test_s4_own_release_asset_passes(self):
        self.assertEqual(urlrule.check(U, "owner/repo"), [])
        self.assertEqual(urlrule.check(U, "Owner/Repo"), [])
        self.assertEqual(urlrule.check("https://github.com/o/r/releases/download/v1/h.txu", "o/r", "host"), [])

    def test_s4_other_repository_refused(self):
        self.assertIn("not the entry's own repository", urlrule.check(U, "owner/other")[0])
        self.assertIn("not the entry's own repository", urlrule.check(U.replace("owner/repo", "evil/repo"), "owner/repo")[0])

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
            self.assertNotEqual(urlrule.check(u, "owner/repo"), [], u)

    def test_whole_url_must_match_no_whitespace_or_control_characters(self):
        for u in (U + "\n", U + " ", " " + U, U + "\t", U.replace("core", "co re"), U.replace("v1", "v\n1"),
                  U.replace("owner/repo", "own.er/repo"), U.replace("owner/repo", "owner/.."), U.replace("owner/repo", "-/repo"),
                  U.replace("/v1/", "/a/b/"), U + "#x", U.replace("/v1/", "/../")):
            self.assertNotEqual(urlrule.check(u, "owner/repo"), [], repr(u))
        self.assertEqual(urlrule.check(U.replace("owner/repo", "o-w/re.po_x").replace("/v1/", "/v1.0+b~2/"), "o-w/re.po_x"), [])

    def test_s4_cfw_and_ue2_refused(self):
        for n in ("fw.cfw", "fw.CFW", "fw.ue2", "fw.UE2"):
            e = urlrule.check("https://github.com/owner/repo/releases/download/v1/" + n, "owner/repo")
            self.assertIn("not in the registry", e[0], n)

    def test_kind_decides_the_extension(self):
        self.assertNotEqual(urlrule.check("https://github.com/o/r/releases/download/v1/x.bin", "o/r"), [])
        self.assertNotEqual(urlrule.check(U.replace("owner/repo", "o/r"), "o/r", "host"), [])


if __name__ == "__main__":
    unittest.main()
