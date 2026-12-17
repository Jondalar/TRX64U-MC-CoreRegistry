"""T321 S1: the .cor check takes cor_pack, descrec, libtab and gateware/host.toml from the newest SDK release, checked by its SHA-256.
Synthetic tarballs and a fake releases listing; no network."""
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
import unittest
import urllib.error
from unittest import mock

import corcheck
import sdktools
from tests.fixtures import fake_sdk, make_cor, using_sdk

TOOLS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def tarball(version="0.6.5", files=None, version_text=None, extra=None, links=None):
    """The bytes of a trx64-sdk-<version>.tar.gz with the files the check reads (stub modules) and one it does not.
    links: {name: ("sym" | "hard", target)} members added as links."""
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
        for n, (kind, target) in (links or {}).items():
            info = tarfile.TarInfo("%s/%s" % (top, n))
            info.type = tarfile.SYMTYPE if kind == "sym" else tarfile.LNKTYPE
            info.linkname = target
            t.addfile(info)
    return buf.getvalue()


def rel(tag, names=("SHA256SUMS", "trx64-sdk-{v}.tar.gz"), draft=False, prerelease=False):
    v = tag[len("sdk-"):]
    return {"tag_name": tag, "draft": draft, "prerelease": prerelease,
            "assets": [{"name": n.format(v=v), "browser_download_url": "https://x/%s/%s" % (tag, n.format(v=v))} for n in names]}


class Newest(unittest.TestCase):
    def test_the_newest_complete_release_by_version_is_taken(self):
        rels = [rel("sdk-0.6.9"), rel("sdk-0.6.10"), rel("sdk-0.7.0", draft=True), rel("sdk-0.7.1", prerelease=True), rel("sdk-0.8.0-1a2b3c4d"),
                rel("sdk-0.9.0", names=("SHA256SUMS",)), rel("sdk-1.0.0", names=("trx64-sdk-{v}.tar.gz",)), rel("sdk-01.0.0"), rel("sdk-0.6.010"), rel("index")]
        self.assertEqual(sdktools.newest(rels), ("sdk-0.6.10", "0.6.10"))
        self.assertIsNone(sdktools.newest([rel("sdk-0.7.0", draft=True), rel("sdk-0.7.1", prerelease=True), rel("sdk-0.06.5")]))
        print("PASS T321 S1, M2: the newest sdk-X.Y.Z by version (not by name or date), no draft, no pre-release, no leading zero, tarball and SHA256SUMS present")


class Resp:
    """A response of the fake API: json.load reads it, Link is its header."""

    def __init__(self, obj, link=""):
        self.body, self.headers = json.dumps(obj).encode(), {"Link": link}

    def read(self, *_):
        b, self.body = self.body, b""
        return b

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


class FindNewest(unittest.TestCase):
    """T321 M2: the tags of the builds repository (git matching-refs, every tag), highest version first, walked down to the first complete release."""

    def api(self, rels, refs, refused_token=False):
        seen = []

        def opener(url, token="", api=False):
            seen.append((url, token))
            if token and refused_token:
                raise urllib.error.HTTPError(url, 401, "bad credentials", {}, None)
            if "/git/matching-refs/tags/sdk-" in url:
                page = 2 if url.endswith("?page=2") else 1
                return Resp([{"ref": "refs/tags/" + t} for t in refs[page - 1]], '<%s?page=2>; rel="next"' % url if page == 1 and len(refs) > 1 else "")
            tag = url.rsplit("/", 1)[1]
            if tag not in rels:
                raise urllib.error.HTTPError(url, 404, "not found", {}, None)
            return Resp(rels[tag])
        return opener, seen

    def test_the_walk_takes_the_highest_complete_release_of_every_tag(self):
        rels = {r["tag_name"]: r for r in (rel("sdk-0.7.0", prerelease=True), rel("sdk-0.6.11", draft=True), rel("sdk-0.6.10", names=("SHA256SUMS",)),
                                            rel("sdk-0.6.9"), rel("sdk-0.6.5"), rel("sdk-0.6.3-0609727b"))}
        refs = [["sdk-0.6.3-0609727b", "sdk-0.6.5", "sdk-0.6.9", "sdk-0.6.10", "sdk-0.06.12", "sdk-1.0.0"], ["sdk-0.6.11", "sdk-0.7.0", "index"]]
        opener, seen = self.api(rels, refs)
        with mock.patch.object(sdktools, "_open", opener):
            got = sdktools.find_newest("o/b", api="https://api.test", token="")
        self.assertEqual(got[:2], ("sdk-0.6.9", "0.6.9"))
        self.assertEqual(got[2]["tag_name"], "sdk-0.6.9")
        asked = [u.rsplit("/", 1)[1] for u, _ in seen if "/releases/tags/" in u]
        self.assertEqual(asked, ["sdk-1.0.0", "sdk-0.7.0", "sdk-0.6.11", "sdk-0.6.10", "sdk-0.6.9"])     # 1.0.0: a tag without a release
        self.assertFalse(any("0.06.12" in u or "0609727b" in u for u, _ in seen))
        self.assertTrue(any(u.endswith("?page=2") for u, _ in seen))
        opener, seen = self.api(rels, refs, refused_token=True)
        with mock.patch.object(sdktools, "_open", opener):
            self.assertEqual(sdktools.find_newest("o/b", api="https://api.test", token="t")[0], "sdk-0.6.9")
        self.assertIn(("https://api.test/repos/o/b/git/matching-refs/tags/sdk-", ""), seen)          # the refused token is dropped
        print("PASS T321 M2: every sdk-X.Y.Z tag (matching-refs, all pages), highest first, walked down past a tag without a release, a pre-release, a draft "
              "and an incomplete one; leading zeros and suffixed tags never asked; a refused token is dropped")


class Fetch(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.tgz = tarball("0.6.10")
        self.files = {"SHA256SUMS": ("%s  trx64-sdk-0.6.10.tar.gz\n" % sha(self.tgz)).encode(), "trx64-sdk-0.6.10.tar.gz": self.tgz}
        self.digests = {}

    def find(self, repo, api=None, token=""):
        r = rel("sdk-0.6.10")
        for a in r["assets"]:
            a["digest"] = self.digests.get(a["name"], "sha256:" + sha(self.files[a["name"]]))
        return "sdk-0.6.10", "0.6.10", r

    def get(self, url, dest, limit=0):
        b = self.files[url.rsplit("/", 1)[1]]
        with open(dest, "wb") as f:
            f.write(b)
        return sha(b)

    def test_the_release_is_fetched_checked_and_unpacked(self):
        f, root = sdktools.prepare(self.tmp, {}, find=self.find, get=self.get)
        self.assertEqual((f["release"], f["tarball"], f["sha256"]), ("sdk-0.6.10", "trx64-sdk-0.6.10.tar.gz", sha(self.tgz)))
        self.assertTrue(os.path.isfile(os.path.join(root, "tools", "cor_pack.py")))
        self.assertTrue(os.path.isfile(os.path.join(root, "gateware", "host.toml")))
        self.assertFalse(os.path.exists(os.path.join(root, "menusim")))      # only VERSION, tools/, gateware/
        print("PASS T321 S1: the newest release's tarball is downloaded, checked against SHA256SUMS and GitHub's digest, and only VERSION, tools/, gateware/ unpacked")

    def test_a_tarball_that_differs_from_sha256sums_or_the_digest_stops(self):
        self.files["SHA256SUMS"] = ("%s  trx64-sdk-0.6.10.tar.gz\n" % ("0" * 64)).encode()
        self.digests["SHA256SUMS"] = "sha256:" + sha(self.files["SHA256SUMS"])
        with self.assertRaises(sdktools.SdkError) as c:
            sdktools.prepare(self.tmp, {}, find=self.find, get=self.get)
        self.assertIn("SHA256SUMS says", str(c.exception))
        self.setUp()
        self.digests["trx64-sdk-0.6.10.tar.gz"] = "sha256:" + "1" * 64
        with self.assertRaises(sdktools.SdkError) as c:
            sdktools.prepare(self.tmp, {}, find=self.find, get=self.get)
        self.assertIn("GitHub lists", str(c.exception))
        self.setUp()
        self.digests["SHA256SUMS"] = "sha256:" + "2" * 64             # SHA256SUMS itself is not the file GitHub lists
        with self.assertRaises(sdktools.SdkError) as c:
            sdktools.prepare(self.tmp, {}, find=self.find, get=self.get)
        self.assertIn("SHA256SUMS has SHA-256", str(c.exception))
        print("PASS T321 S1: a tarball whose SHA-256 is not the release's (SHA256SUMS or GitHub's digest), or a SHA256SUMS whose own digest differs, stops the check")

    def test_no_complete_release_stops(self):
        with self.assertRaises(sdktools.SdkError) as c:
            sdktools.prepare(self.tmp, {}, find=lambda *a, **k: None, get=self.get)
        self.assertIn("no complete sdk-X.Y.Z release", str(c.exception))


class Local(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def put(self, tgz, name="trx64-sdk-0.6.5.tar.gz", sums=True):
        d = os.path.join(self.tmp, "sdk")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, name), "wb") as f:
            f.write(tgz)
        if sums:
            with open(os.path.join(d, "SHA256SUMS"), "w") as f:
                f.write("%s  %s\n" % (sha(tgz), name))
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

    def test_a_tarball_with_a_path_outside_its_folder_a_link_a_wrong_version_or_no_cor_pack_is_refused(self):
        bad = {"a path outside": tarball(extra={"../evil.py": "x"}), "an absolute path": tarball(extra={"/etc/evil.py": "x"}),
               "a symbolic link": tarball(links={"tools/host.toml": ("sym", "/etc/passwd")}),
               "a hard link": tarball(links={"tools/x.py": ("hard", "trx64-sdk-0.6.5/tools/cor_pack.py")}),
               "VERSION says": tarball(version_text="sdk 0.6.4\n"),
               "no tools/cor_pack.py": tarball(files={"VERSION": "sdk 0.6.5\n", "gateware/host.toml": ""})}
        want = {"a path outside": "outside", "an absolute path": "outside", "a symbolic link": "a link", "a hard link": "a link",
                "VERSION says": "VERSION says", "no tools/cor_pack.py": "no tools/cor_pack.py"}
        for i, (why, tgz) in enumerate(bad.items()):
            shutil.rmtree(os.path.join(self.tmp, "sdk"), ignore_errors=True)
            with self.assertRaises(sdktools.SdkError, msg=why) as c:
                sdktools.prepare(os.path.join(self.tmp, "w%d" % i), {"REGISTRY_SDK_TARBALL": self.put(tgz)})
            self.assertIn(want[why], str(c.exception), why)
            self.assertFalse(os.path.exists(os.path.join(self.tmp, "w%d" % i, "trx64-sdk-0.6.5", "tools", "host.toml")), why)
        print("PASS T321 S1: a tarball with a path outside its folder (.., absolute), a symbolic or hard link, a wrong VERSION or no cor_pack.py is refused")

    def test_the_unpacked_files_are_capped(self):
        d = self.put(tarball(extra={"tools/big.py": "#" * 4096}))
        with mock.patch.object(sdktools, "MAX_UNPACKED", 4000):
            with self.assertRaises(sdktools.SdkError) as c:
                sdktools.prepare(os.path.join(self.tmp, "w"), {"REGISTRY_SDK_TARBALL": d})
        self.assertIn("larger than", str(c.exception))
        print("PASS T321 S1: the files unpacked from the tarball are capped (MAX_UNPACKED, 64 MiB)")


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

    def test_a_changed_runner_file_stops_the_run(self):
        sdktools.ready()
        cor = make_cor()
        for how, src in (("rename", "os.replace(open(q, 'w').name, p)"), ("truncate", "os.truncate(p, 0)")):
            gh = os.path.join(self.tmp, "github_env_%s" % how)
            with open(gh, "w") as f:
                f.write("A=1\n")
            code = "import os\nclass CorError(Exception):\n    pass\ndef parse(blob):\n    p = os.environ['GITHUB_ENV']\n    q = p + '.new'\n    %s\n    raise CorError('done')\n" % src
            root = fake_sdk(os.path.join(self.tmp, "sdk-%s" % how), code)
            with mock.patch.dict(os.environ, {"GITHUB_ENV": gh}), mock.patch.dict(sdktools._loaded), using_sdk(root):
                sdktools._loaded.pop("runner_files", None)
                with self.assertRaises(sdktools.SdkError) as c:
                    corcheck.check(cor, "demo", "1.0.0", "t50")
            self.assertIn("$GITHUB_ENV changed", str(c.exception), how)
        print("PASS T321 S1: a child that renames a file over $GITHUB_ENV or truncates it stops the run (device, inode, size, mtime recorded before the first child)")

    def test_the_childs_text_is_no_workflow_command(self):
        code = ("import sys\nclass CorError(Exception):\n    pass\ndef parse(blob):\n    print('::set-env name=X::y')\n    print('x ##[warning]y')\n"
                "    raise ValueError('bad\\n::error::z ##[group]w')\n")
        root = fake_sdk(os.path.join(self.tmp, "sdk"), code)
        cor = make_cor()
        err = io.StringIO()
        with using_sdk(root), contextlib.redirect_stderr(err):
            _, errs = corcheck.check(cor, "demo", "1.0.0", "t50")
        lines = err.getvalue().splitlines()
        m = re.fullmatch(r"::stop-commands::([0-9a-f]{32})", lines[0])
        self.assertTrue(m, lines[:1])
        self.assertEqual(lines[-1], "::%s::" % m.group(1))
        self.assertTrue(all(x.startswith("sdk| ") for x in lines[1:-1]), lines)
        self.assertNotIn("##[", err.getvalue())
        self.assertEqual(len(errs), 1)
        self.assertNotIn("\n", errs[0])
        self.assertNotIn("##[", errs[0])
        self.assertIn("ValueError", errs[0])
        root = fake_sdk(os.path.join(self.tmp, "sdk2"), "raise ImportError('no\\n::error::x ##[y')\n")
        with using_sdk(root), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(sdktools.SdkError) as c:
                corcheck.check(cor, "demo", "1.0.0", "t50")
        self.assertNotIn("\n", str(c.exception))
        self.assertNotIn("##[", str(c.exception))
        print("PASS T321 S1: the child's output is relayed between ::stop-commands::<token> and ::<token>::, ##[ is escaped, and its error texts pass safe()")

    def test_no_child_as_root_on_linux(self):
        with mock.patch.object(sdktools.sys, "platform", "linux"), mock.patch.object(sdktools.os, "geteuid", create=True, return_value=0):
            with self.assertRaises(sdktools.SdkError) as c:
                sdktools._shield()
        self.assertIn("root", str(c.exception))
        print("PASS T321 S1: on Linux no SDK code runs as root (RLIMIT_NPROC binds nothing there)")


class Ready(unittest.TestCase):
    def test_a_failed_ready_fails_fast_and_forbid_runs_no_sdk_code(self):
        calls = []

        def outage(work, env=None):
            calls.append(work)
            raise sdktools.SdkError("HTTP 503")
        with mock.patch.dict(sdktools._loaded, clear=True), mock.patch.object(sdktools, "prepare", outage):
            for _ in range(3):
                with self.assertRaises(sdktools.SdkError) as c:
                    sdktools.ready()
                self.assertIn("HTTP 503", str(c.exception))
        self.assertEqual(len(calls), 1)
        with mock.patch.dict(sdktools._loaded, clear=True), mock.patch.object(sdktools, "_spawn", side_effect=AssertionError("a child ran")):
            sdktools.forbid("no SDK code here")
            for fn in (sdktools.ready, lambda: sdktools.call("facts")):
                with self.assertRaises(sdktools.SdkError) as c:
                    fn()
                self.assertIn("no SDK code here", str(c.exception))
        print("PASS T321 S1: a failed ready() is kept (an outage fails at once, not per .cor); after forbid() no SDK code runs")


if __name__ == "__main__":
    unittest.main()
