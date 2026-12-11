"""The pull request check end to end on a temporary checkout; the download is replaced by the bytes of a synthetic .cor (S3's real download: registry CI)."""
import hashlib
import os
import tempfile
import unittest

import checkpr
from tests.fixtures import entry_text, make_cor

HOOK_BAD = '[[step]]\ndo = "write"\npath = "../x"\ntext = "x"\n'


class CheckPrTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.head, self.base = os.path.join(self.tmp.name, "head"), os.path.join(self.tmp.name, "base")
        for d in (self.head, self.base):
            os.makedirs(os.path.join(d, "cores"))
        open(os.path.join(self.base, "free-sources.toml"), "w").write("# empty\n")

    def tearDown(self):
        self.tmp.cleanup()

    def put(self, rel, data):
        with open(os.path.join(self.head, rel), "wb" if isinstance(data, bytes) else "w") as f:
            f.write(data)

    def run_pr(self, cor, mutate=None, part="t50", files=None, **kw):
        sha = hashlib.sha256(cor).hexdigest()
        t = {"size": len(cor), "sha256": sha}
        t.update(mutate or {})
        self.put("cores/demo.toml", entry_text(parts={part: t}))
        files = files or [("cores/demo.toml", "added")]
        return checkpr.check(self.head, self.base, files, fetch=lambda u: cor, **kw)

    def test_pass(self):
        self.assertEqual(self.run_pr(make_cor()), [])
        self.assertEqual(self.run_pr(make_cor(part="t100", version="1.0.0"), part="t100"), [])

    def test_s3_wrong_sha_and_size_show_both_values(self):
        errs = self.run_pr(make_cor(), {"sha256": "0" * 64, "size": 5})
        self.assertEqual(len(errs), 2)
        self.assertIn("the entry says %s" % ("0" * 64), errs[1])
        self.assertIn("the entry says 5, the file has", errs[0])

    def test_s4_foreign_url_is_refused_before_any_download(self):
        errs = self.run_pr(make_cor(), {"url": "https://github.com/evil/repo/releases/download/v1/x.cor"})
        self.assertIn("not the entry's own repository", errs[0])

    def test_s5_part_mismatch(self):
        errs = self.run_pr(make_cor(part="t50"), part="t100")
        self.assertIn("IDCODE", "\n".join(errs))

    def test_s6_bad_hook_reaches_the_report(self):
        errs = self.run_pr(make_cor(pre=HOOK_BAD))
        self.assertEqual(len(errs), 1)
        self.assertIn("record 9 (pre hook), line 1", errs[0])

    def test_s6_fetch_url_refused_with_the_empty_free_list(self):
        h = '[[step]]\ndo = "fetch"\nurl = "https://free.example/x"\nsha256 = "%s"\n' % ("a" * 64)
        self.assertIn("free-sources", self.run_pr(make_cor(post=h))[0])

    def test_s7_binary_file_in_the_pull_request(self):
        self.put("cores/demo.cor", b"\0\1\2")
        errs = self.run_pr(make_cor(), files=[("cores/demo.toml", "added"), ("cores/demo.cor", "added")])
        self.assertTrue(any("cores/demo.cor: binary file" in e for e in errs), errs)

    def test_s1_duplicate_id_of_a_changed_entry(self):
        self.put("cores/other.toml", entry_text())             # id demo in other.toml
        errs = self.run_pr(make_cor(), files=[("cores/demo.toml", "added"), ("cores/other.toml", "added")])
        self.assertTrue(any("already used" in e for e in errs), errs)

    def test_offline_skips_the_download(self):
        self.put("cores/demo.toml", entry_text())
        self.assertEqual(checkpr.check(self.head, self.base, [("cores/demo.toml", "added")], fetch=None, offline=True), [])

    def test_symlink_in_the_pull_request_is_refused(self):
        os.symlink("/etc/passwd", os.path.join(self.head, "cores", "link.toml"))
        errs = checkpr.check(self.head, self.base, [("cores/link.toml", "added")], offline=True)
        self.assertTrue(any("symbolic link" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
