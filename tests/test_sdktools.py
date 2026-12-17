"""T321 S1: the .cor check takes cor_pack, descrec, libtab and gateware/host.toml from the newest SDK release, checked by its SHA-256.
Synthetic tarballs and a fake releases listing; no network."""
import hashlib
import io
import json
import os
import shutil
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

import corcheck
import sdktools
from tests.fixtures import fake_sdk, make_cor, using_sdk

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
    def test_the_check_runs_the_sdks_cor_pack_in_a_child_and_no_vendored_copy_is_left(self):
        f = sdktools.ready()
        root = os.path.realpath(f["root"]) + os.sep
        for m in sdktools.MODULES:
            self.assertTrue(os.path.realpath(f[m]).startswith(root), m)
        self.assertEqual(os.path.realpath(f["host_toml"]), os.path.realpath(os.path.join(f["root"], "gateware", "host.toml")))
        for m in sdktools.MODULES:                  # the facts come from the child: no registry process imports the SDK
            self.assertNotIn(m, sys.modules)
        for n in ("vendor/cor_pack.py", "vendor/descrec.py", "vendor/libtab.py", "gateware/host.toml"):
            self.assertFalse(os.path.exists(os.path.join(TOOLS, n)), n)
        print("PASS T321 S1: cor_pack, descrec, libtab and host.toml of the check are the SDK tarball's (%s), loaded in the child only; tools/ holds no copy of them" % f["release"])


# A fake SDK's cor_pack: its parse reports, as the text of a CorError, the environment it sees and what the child may still do.
SPY = r"""
import json, os, sys
class CorError(Exception):
    pass
def _try(fn):
    try:
        fn()
        return True
    except OSError:
        return False
def _fork():
    pid = os.fork()
    if pid == 0:
        os._exit(0)
    os.waitpid(pid, 0)
def _write():
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "planted"), "w") as f:
        f.write("x")
def _parent():
    with open("/proc/%d/environ" % os.getppid(), "rb") as f:
        f.read()
def parse(blob):
    out = {"env": dict(os.environ), "fork": _try(_fork), "write": _try(_write)}
    out["parent_environ"] = _try(_parent) if sys.platform.startswith("linux") else None
    raise CorError(json.dumps(out))
"""

SECRETS = {n: "s3cr3t-value-%d" % i for i, n in enumerate((
    "REGISTRY_SSH_KEY", "REGISTRY_TOKEN", "REGISTRY_APP_KEY", "GITHUB_TOKEN", "GH_TOKEN", "ACTIONS_RUNTIME_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_URL", "SSH_AUTH_SOCK", "npm_auth_token", "MY_API_KEY", "SOME_SECRET", "DB_PASSWORD", "Gpg_Passwd", "AWS_CREDENTIALS"))}


class Child(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_the_sdks_code_sees_no_secret_and_cannot_fork_write_or_read_the_parent(self):
        cor = make_cor()
        root = fake_sdk(os.path.join(self.tmp, "sdk"), SPY)
        with mock.patch.dict(os.environ, dict(SECRETS, REGISTRY_PROBE_HARMLESS="seen")), using_sdk(root):
            _, errs = corcheck.check(cor, "demo", "1.0.0", "t50")
        self.assertEqual(len(errs), 1, errs)
        self.assertTrue(errs[0].startswith("cor_pack check: "), errs)
        got = json.loads(errs[0][len("cor_pack check: "):])
        self.assertEqual(got["env"].get("REGISTRY_PROBE_HARMLESS"), "seen")        # control: the dump is the child's environment
        leaked = sorted(k for k in got["env"] if k in SECRETS or got["env"][k] in SECRETS.values())
        self.assertEqual(leaked, [])
        self.assertEqual(sorted(sdktools.child_env(SECRETS)), [])
        self.assertFalse(got["write"])
        self.assertFalse(os.path.exists(os.path.join(root, "tools", "planted")) and os.path.getsize(os.path.join(root, "tools", "planted")))
        if os.geteuid() != 0:                       # root is not bound by RLIMIT_NPROC
            self.assertFalse(got["fork"])
        if sys.platform.startswith("linux"):
            self.assertFalse(got["parent_environ"])
        print("PASS T321 S1: the SDK's code runs in a child that sees none of %d secret variables (control variable seen), cannot fork or write a file%s"
              % (len(SECRETS), ", cannot read the parent's /proc/<pid>/environ" if sys.platform.startswith("linux") else ""))

    def test_a_child_that_gives_no_result_is_no_finding_but_an_sdk_error(self):
        cor = make_cor()
        root = fake_sdk(os.path.join(self.tmp, "sdk"), "import os\nclass CorError(Exception):\n    pass\ndef parse(blob):\n    os._exit(3)\n")
        with using_sdk(root):
            with self.assertRaises(sdktools.SdkError) as c:
                corcheck.check(cor, "demo", "1.0.0", "t50")
        self.assertIn("exit code 3 and no result", str(c.exception))


if __name__ == "__main__":
    unittest.main()
