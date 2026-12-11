import unittest

import hookscheck
from tests.fixtures import make_cor
import corcheck

HOSTS = {"free.example"}


def fetch(*lines):
    return step('do = "fetch"', 'rom = "R"', 'page = "https://example.org/p"', *lines)


def step(*lines):
    return "\n".join(["[[step]]"] + list(lines)) + "\n"


class HooksCheckTest(unittest.TestCase):
    def run_check(self, text, hosts=HOSTS):
        return hookscheck.check("record 9 (pre hook)", text, hosts)

    def test_s6_valid_hook_with_every_command_passes(self):
        text = (step('do = "mkdir"', 'path = "disks"') + step('do = "write"', 'path = "a/b.cfg"', 'text = "x"') +
                step('do = "copy"', 'from = "a/b.cfg"', 'to = "a/c.cfg"') + step('do = "ask"', 'text = "Download?"') +
                step('do = "cfg set"', 'key = "k"', 'value = "v"') +
                step('do = "fetch"', 'rom = "System ROM"', 'page = "https://example.org/x"', 'url = "https://free.example/s.rom"', 'sha256 = "%s"' % ("a" * 64)) +
                step('do = "fetch"', 'rom = "Other"', 'page = "https://example.org/y"'))
        self.assertEqual(self.run_check(text), [])

    def test_s6_forty_commands_pass(self):
        self.assertEqual(self.run_check(step('do = "mkdir"', 'path = "d"') * 40), [])

    def test_s6_unknown_command_names_record_and_line(self):
        text = step('do = "mkdir"', 'path = "a"') + "\n" + step('do = "rm"', 'path = "a"')
        errs = self.run_check(text)
        self.assertEqual(len(errs), 1)
        self.assertIn("record 9 (pre hook), line 5 (step 2): unknown command 'rm'", errs[0])

    def test_s6_paths_leaving_the_core_folder(self):
        for p in ("../x", "a/../../x", "/etc/x", "/SD/x", "usb0:x", "a\\\\b", "a//b", "./a", ""):
            errs = self.run_check(step('do = "write"', 'path = "%s"' % p, 'text = "x"'))
            self.assertEqual(len(errs), 1, p)
            self.assertIn("leaves the core's folder", errs[0])
        errs = self.run_check(step('do = "copy"', 'from = "a"', 'to = "../b"'))
        self.assertIn("to '../b'", errs[0])
        errs = self.run_check(step('do = "mkdir"', 'path = "%s"' % ("a" * 101)))
        self.assertIn("longer than", errs[0])

    def test_s6_fetch_host_not_on_the_free_list_refused(self):
        s = fetch('url = "https://other.example/s.rom"', 'sha256 = "%s"' % ("a" * 64))
        self.assertIn("'other.example' is not on the free-sources list", self.run_check(s)[0])
        self.assertIn("not on the free-sources list", self.run_check(s, set())[0])      # the list starts empty: every url is refused
        self.assertIn("must be https", self.run_check(fetch('url = "http://free.example/s.rom"', 'sha256 = "%s"' % ("a" * 64)))[0])
        self.assertIn("needs its sha256", self.run_check(fetch('url = "https://free.example/s.rom"'))[0])

    def test_s6_no_variables_no_loops_nothing_but_steps(self):
        self.assertIn("top-level key 'vars'", self.run_check('[vars]\nx = 1\n' + step('do = "ask"'))[0])
        self.assertIn("top-level key 'repeat'", self.run_check('repeat = 3\n' + step('do = "ask"'))[0])
        self.assertIn("unknown command", self.run_check(step('do = "for"', 'path = "a"'))[0])

    def test_s6_toml_error_and_missing_field(self):
        self.assertIn("not valid TOML", self.run_check("[[step]\n")[0])
        self.assertIn("mkdir needs 'path'", self.run_check(step('do = "mkdir"'))[0])

    def test_s6_key_whitelist_and_fetch_page(self):
        self.assertIn("mkdir has no key 'text'", self.run_check(step('do = "mkdir"', 'path = "a"', 'text = "x"'))[0])
        self.assertIn("fetch needs 'page'", self.run_check(step('do = "fetch"', 'rom = "R"'))[0])
        self.assertIn("write needs 'text'", self.run_check(step('do = "write"', 'path = "a"'))[0])

    def test_s6_inline_array_and_non_string_do_report_without_crashing(self):
        errs = self.run_check('step = [{do = "mkdir", path = "a"}, {do = "rm", path = "b"}]\n')
        self.assertEqual(len(errs), 1)
        self.assertIn("line 1 (step 2): unknown command 'rm'", errs[0])
        self.assertIn("unknown command", self.run_check('step = [{do = ["mkdir"], path = "a"}]\n')[0])
        self.assertIn("unknown command", self.run_check(step('do = 3'))[0])

    def test_s6_free_sources_file(self):
        self.assertEqual(hookscheck.free_hosts("# empty\n"), (set(), []))
        self.assertEqual(hookscheck.free_hosts('[[source]]\nhost = "Free.Example"\n'), ({"free.example"}, []))
        self.assertTrue(hookscheck.free_hosts('[[source]]\nname = "x"\n')[1])

    def test_s6_from_a_packed_cor(self):
        bad = step('do = "write"', 'path = "../x"', 'text = "x"')
        hooks, errs = corcheck.check(make_cor(post=bad), "demo", "1.0.0", "t50")
        self.assertEqual(errs, [])
        out = hookscheck.check_hooks(hooks, set())
        self.assertEqual(len(out), 1)
        self.assertIn("record 10 (post hook), line 1", out[0])


if __name__ == "__main__":
    unittest.main()
