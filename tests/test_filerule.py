import unittest

import filerule


class FileRuleTest(unittest.TestCase):
    def test_s7_text_files_pass(self):
        self.assertEqual(filerule.check_file("cores/x.toml", b"id = 'x'\n"), [])
        self.assertEqual(filerule.check_file("cores/x.toml.sig", b"-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"), [])
        self.assertEqual(filerule.check_file("README.md"), [])

    def test_s7_binary_by_extension_refused(self):
        for n in ("a.cor", "a.txu", "a.d64", "a.crt", "a.PNG", "cores/a.cor", "a.zip", "a.rom"):
            self.assertIn("binary file", filerule.check_file(n, b"text")[0], n)

    def test_s7_binary_by_content_refused(self):
        self.assertIn("NUL", filerule.check_file("notes.txt", b"ab\0cd")[0])
        self.assertIn("UTF-8", filerule.check_file("notes.txt", b"\xff\xfe\xfa")[0])

    def test_control_characters_in_a_name_are_refused_and_escaped(self):
        e = filerule.check_file("cores/a\nb.toml", b"x")
        self.assertIn("control character", e[0])
        self.assertNotIn("\n", e[0])

    def test_entry_and_signature_size_and_form(self):
        self.assertIn("more than 4096", filerule.check_file("cores/x.toml", b"#" * 5000)[0])
        sig = b"-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"
        self.assertEqual(filerule.check_file("cores/x.toml.sig", sig), [])
        for bad in (sig + sig, b"x\n" + sig, sig + b"x", b"", sig.replace(b"AAAA", b"A" * 3000)):
            self.assertIn("armored SSH signature", filerule.check_file("cores/x.toml.sig", bad)[0])

    def test_s7_pull_request_files(self):
        files = [("cores/x.toml", "added"), ("cores/x.cor", "added")]
        errs = filerule.check_files(files, lambda p: b"text")
        self.assertEqual(len(errs), 1)
        self.assertIn("cores/x.cor", errs[0])
        # a deleted binary is no addition
        self.assertEqual(filerule.check_files([("old.cor", "removed")]), [])


if __name__ == "__main__":
    unittest.main()
