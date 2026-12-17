"""T321 S1: the .cor check takes cor_pack, descrec, libtab and gateware/host.toml from the newest SDK release, checked by its SHA-256.
Synthetic tarballs and a fake releases listing; no network."""
import hashlib
import io
import os
import shutil
import tarfile
import tempfile
import unittest

import corcheck
import sdktools

TOOLS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def tarball(version="0.6.5", files=None, version_text=None, extra=None):
    """The bytes of a trx64-sdk-<version>.tar.gz with the files the check reads (stub modules) and one it does not."""
    top = "trx64-sdk-%s" % version
    files = files if files is not None else {
        "VERSION": version_text if version_text is not None else "sdk %s\nbase_api 4.2\n" % version,
        "tools/cor_pack.py": "MARK = 1\n", "tools/descrec.py": "", "tools/libtab.py": "", "gateware/host.toml": "[io]\n",
        "menusim/tools/descrec.py": "NOT = 1\n",
    }
    files = dict(files, **(extra or {}))
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for n, text in files.items():
            b = text.encode()
            info = tarfile.TarInfo(n if n.startswith("/") or n.startswith("..") else "%s/%s" % (top, n))
            info.size = len(b)
            t.addfile(info, io.BytesIO(b))
    return buf.getvalue()


def rel(tag, names=("SHA256SUMS", "trx64-sdk-{v}.tar.gz"), draft=False):
    v = tag[len("sdk-"):]
    return {"tag_name": tag, "draft": draft, "assets": [{"name": n.format(v=v), "browser_download_url": "https://x/%s/%s" % (tag, n.format(v=v))} for n in names]}


class Newest(unittest.TestCase):
    def test_the_newest_complete_release_by_version_is_taken(self):
        rels = [rel("sdk-0.6.9"), rel("sdk-0.6.10"), rel("sdk-0.7.0", draft=True), rel("sdk-0.8.0-1a2b3c4d"), rel("sdk-0.9.0", names=("SHA256SUMS",)),
                rel("sdk-1.0.0", names=("trx64-sdk-{v}.tar.gz",)), rel("index")]
        self.assertEqual(sdktools.newest(rels), ("sdk-0.6.10", "0.6.10"))
        self.assertIsNone(sdktools.newest([rel("sdk-0.7.0", draft=True)]))
        print("PASS T321 S1: the newest sdk-X.Y.Z by version (not by name or date), no draft, tarball and SHA256SUMS present (MultiCore's rule, T303 D10)")


class Fetch(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.tgz = tarball("0.6.10")
        self.files = {"SHA256SUMS": ("%s  trx64-sdk-0.6.10.tar.gz\n" % sha(self.tgz)).encode(), "trx64-sdk-0.6.10.tar.gz": self.tgz}
        self.digests = {}

    def lister(self, repo, api=None, token=""):
        r = rel("sdk-0.6.10")
        for a in r["assets"]:
            a["digest"] = self.digests.get(a["name"], "sha256:" + sha(self.files[a["name"]]))
        return [rel("sdk-0.6.9"), r]

    def get(self, url, dest, limit=0):
        b = self.files[url.rsplit("/", 1)[1]]
        open(dest, "wb").write(b)
        return sha(b)

    def test_the_release_is_fetched_checked_and_unpacked(self):
        f, root = sdktools.prepare(self.tmp, {}, lister=self.lister, get=self.get)
        self.assertEqual((f["release"], f["tarball"], f["sha256"]), ("sdk-0.6.10", "trx64-sdk-0.6.10.tar.gz", sha(self.tgz)))
        self.assertTrue(os.path.isfile(os.path.join(root, "tools", "cor_pack.py")))
        self.assertTrue(os.path.isfile(os.path.join(root, "gateware", "host.toml")))
        self.assertFalse(os.path.exists(os.path.join(root, "menusim")))      # only VERSION, tools/ and gateware/
        print("PASS T321 S1: the newest release's tarball is downloaded, checked against SHA256SUMS and GitHub's digest, and only VERSION, tools/, gateware/ unpacked")

    def test_a_tarball_that_differs_from_sha256sums_or_the_digest_stops(self):
        self.files["SHA256SUMS"] = ("%s  trx64-sdk-0.6.10.tar.gz\n" % ("0" * 64)).encode()
        self.digests["SHA256SUMS"] = "sha256:" + sha(self.files["SHA256SUMS"])
        with self.assertRaises(sdktools.SdkError) as c:
            sdktools.prepare(self.tmp, {}, lister=self.lister, get=self.get)
        self.assertIn("SHA256SUMS says", str(c.exception))
        self.setUp()
        self.digests["trx64-sdk-0.6.10.tar.gz"] = "sha256:" + "1" * 64
        with self.assertRaises(sdktools.SdkError) as c:
            sdktools.prepare(self.tmp, {}, lister=self.lister, get=self.get)
        self.assertIn("GitHub lists", str(c.exception))
        print("PASS T321 S1: a tarball whose SHA-256 is not the release's (SHA256SUMS or GitHub's digest) stops the check")


class Local(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def put(self, tgz, name="trx64-sdk-0.6.5.tar.gz", sums=True):
        d = os.path.join(self.tmp, "sdk")
        os.makedirs(d, exist_ok=True)
        open(os.path.join(d, name), "wb").write(tgz)
        if sums:
            open(os.path.join(d, "SHA256SUMS"), "w").write("%s  %s\n" % (sha(tgz), name))
        return d

    def test_a_local_tarball_or_folder_is_checked_against_its_sha256sums(self):
        d = self.put(tarball())
        for where in (d, os.path.join(d, "trx64-sdk-0.6.5.tar.gz")):
            f, root = sdktools.prepare(os.path.join(self.tmp, "w"), {"REGISTRY_SDK_TARBALL": where})
            self.assertEqual(f["release"], "sdk-0.6.5")
        open(os.path.join(d, "SHA256SUMS"), "w").write("%s  trx64-sdk-0.6.5.tar.gz\n" % ("0" * 64))
        with self.assertRaises(sdktools.SdkError):
            sdktools.prepare(os.path.join(self.tmp, "w2"), {"REGISTRY_SDK_TARBALL": d})
        os.remove(os.path.join(d, "SHA256SUMS"))
        with self.assertRaises(sdktools.SdkError) as c:
            sdktools.prepare(os.path.join(self.tmp, "w3"), {"REGISTRY_SDK_TARBALL": d})
        self.assertIn("no SHA256SUMS", str(c.exception))
        print("PASS T321 S1: a local tarball (REGISTRY_SDK_TARBALL, tests and offline) is checked against the SHA256SUMS beside it, never taken unchecked")

    def test_a_tarball_with_a_path_outside_its_folder_a_wrong_version_or_no_cor_pack_is_refused(self):
        bad = {"a path outside": tarball(extra={"../evil.py": "x"}), "VERSION says": tarball(version_text="sdk 0.6.4\n"),
               "no tools/cor_pack.py": tarball(files={"VERSION": "sdk 0.6.5\n", "gateware/host.toml": ""})}
        for i, (why, tgz) in enumerate(bad.items()):
            shutil.rmtree(os.path.join(self.tmp, "sdk"), ignore_errors=True)
            with self.assertRaises(sdktools.SdkError) as c:
                sdktools.prepare(os.path.join(self.tmp, "w%d" % i), {"REGISTRY_SDK_TARBALL": self.put(tgz)})
            self.assertIn(why.split()[0], str(c.exception), why)


class Loaded(unittest.TestCase):
    def test_the_check_runs_the_sdks_cor_pack_and_no_vendored_copy_is_left(self):
        cp = corcheck.cor_pack()
        f = sdktools.facts()
        self.assertTrue(os.path.realpath(cp.__file__).startswith(os.path.realpath(f["root"]) + os.sep))
        self.assertTrue(os.path.realpath(cp.descrec.__file__).startswith(os.path.realpath(f["root"]) + os.sep))
        self.assertTrue(os.path.realpath(cp.libtab.__file__).startswith(os.path.realpath(f["root"]) + os.sep))
        self.assertEqual(os.path.realpath(cp.descrec.HOST_TOML_A), os.path.realpath(os.path.join(f["root"], "gateware", "host.toml")))
        for n in ("vendor/cor_pack.py", "vendor/descrec.py", "vendor/libtab.py", "gateware/host.toml"):
            self.assertFalse(os.path.exists(os.path.join(TOOLS, n)), n)
        print("PASS T321 S1: cor_pack, descrec, libtab and host.toml of the check are the SDK tarball's (%s); tools/ holds no copy of them" % f["release"])


if __name__ == "__main__":
    unittest.main()
