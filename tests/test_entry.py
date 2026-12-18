import unittest

import entry
from tests.fixtures import entry_text


class EntryTest(unittest.TestCase):
    def ok(self, text, name="cores/demo.toml"):
        d, errs = entry.validate(text, name)
        self.assertEqual(errs, [])
        return d

    def refused(self, text, *words, name="cores/demo.toml"):
        d, errs = entry.validate(text, name)
        self.assertIsNone(d)
        joined = "\n".join(errs)
        for w in words:
            self.assertIn(w, joined)

    def test_s1_full_entry_passes(self):
        d = self.ok(entry_text())
        self.assertEqual(d["t50"]["size"], 1000)
        self.ok(entry_text(parts={"t50": {}, "t100": {}}))
        self.ok(entry_text(parts={"t100": {}}))

    def test_s1_listed_takes_its_three_values_or_nothing(self):
        self.ok(entry_text())
        for v in ("hidden", "test", "stable"):
            self.assertEqual(self.ok(entry_text(listed=v))["listed"], v)
        self.ok(entry_text(kind="host", cid="host-x", listed="test"), name="cores/host-x.toml")
        for v in ("Hidden", "", "listed", "no", 1, True):
            self.refused(entry_text(listed=v), "cores/demo.toml: field 'listed': '%s' is not one of hidden, test, stable" % v)
        print("PASS T239.4.6 S1: listed is hidden, test, stable or missing; any other value is refused naming file, field and the three values")

    def test_s1_every_missing_field_is_named(self):
        for f in ("id", "name", "kind", "state", "maintainer", "repository"):
            self.refused(entry_text(**{f: None}), "field '%s': missing" % f)
        for f in ("version", "url", "size", "sha256", "idcode"):
            self.refused(entry_text(parts={"t50": {f: None}}), "field 't50.%s': missing" % f)

    def test_s1_unknown_kind_state_part(self):
        self.refused(entry_text(kind="app"), "field 'kind'")
        self.refused(entry_text(state="alive"), "field 'state'")
        self.refused(entry_text() + "\n[t200]\nversion = \"1.0.0\"\n", "field 't200': unknown")

    def test_s1_no_part_and_bad_values(self):
        self.refused(entry_text(parts={}), "no part table")
        self.refused(entry_text(parts={"t50": {"sha256": "XY"}}), "t50.sha256")
        self.refused(entry_text(parts={"t50": {"size": 0}}), "t50.size")
        self.refused(entry_text(parts={"t50": {"version": "1.0"}}), "t50.version")
        self.refused(entry_text(parts={"t50": {"extra": 1}}), "t50.extra")
        self.refused(entry_text(maintainer="a b"), "maintainer")
        self.refused(entry_text(repository="nope"), "repository")
        self.refused("id = ", "not valid TOML")

    def test_s5_idcode_must_be_the_part(self):
        self.refused(entry_text(parts={"t100": {"idcode": "0362c093"}}), "t100.idcode", "03631093")
        self.refused(entry_text(parts={"t50": {"idcode": "03631093"}}), "t50.idcode")

    def test_repository_follows_the_github_name_rules_and_size_cap(self):
        for r in ("a.b/c", "a/..", "a/.", "-a/b", "a/b c", "a/b/c", "/b", "a/"):
            self.refused(entry_text(repo=r, parts={"t50": {"url": "https://github.com/x/y/releases/download/v/a.cor"}}), "repository")
        self.refused(entry_text() + "# " + "x" * 4100 + "\n", "more than 4096 bytes")

    def test_s1_id_equals_file_name_and_is_unique(self):
        self.refused(entry_text(), "does not match the file name", name="cores/other.toml")
        files = {"cores/demo.toml": entry_text(), "cores/other.toml": entry_text(cid="other")}
        ents, errs = entry.validate_set(files)
        self.assertEqual(errs, [])
        self.assertEqual(len(ents), 2)
        # two files, one id: the second file is named, the file-name rule fires as well
        files = {"cores/a.toml": entry_text(cid="same"), "cores/b.toml": entry_text(cid="same")}
        _, errs = entry.validate_set(files)
        self.assertTrue(any("'same' is already used by cores/a.toml" in e for e in errs), errs)

    def test_host_kind_needs_the_host_prefix_and_back(self):
        self.refused(entry_text(kind="host"), "starting 'host-'")
        self.refused(entry_text(cid="host-x", repo="a/b"), "starting 'host-'", name="cores/host-x.toml")
        d, errs = entry.validate(entry_text(cid="host-x", kind="host", repo="a/b", parts={"t50": {"url": "https://github.com/a/b/releases/download/v1/h.txu"}}),
                                 "cores/host-x.toml")
        self.assertEqual(errs, [])


if __name__ == "__main__":
    unittest.main()
