#!/usr/bin/env python3
"""The pull request check (T239.4.1 P3). Runs from the default branch's copy of the tools; the pull request's files are read as DATA
from --head (a checkout of the pull request, never run). Usage:
  checkpr.py --head DIR --base DIR --files changed.json [--offline]
changed.json: [{"filename": "cores/x.toml", "status": "added"}, ...] as `gh api repos/R/pulls/N/files` gives it.
--base DIR: the default branch checkout (free-sources.toml is read from there, not from the pull request)."""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import corcheck  # noqa: E402
import download  # noqa: E402
import entry as entrymod  # noqa: E402
import filerule  # noqa: E402
import hookscheck  # noqa: E402
import urlrule  # noqa: E402
from common import PARTS, RegError  # noqa: E402

ENTRY = "cores/"


def _read(root, rel):
    p = os.path.join(root, rel)
    if os.path.islink(p):
        raise RegError("%s: a symbolic link" % rel)
    with open(p, "rb") as f:
        return f.read()


def check(head, base, files, fetch=download.fetch, offline=False):
    """Error lines for the pull request: files = [(path, status)]."""
    errs = []
    for p, _ in files:
        if p.startswith("/") or ".." in p.split("/"):
            return ["%s: path outside the repository" % p]

    def reader(rel):
        try:
            return _read(head, rel)
        except (OSError, RegError):
            return None
    for p, st in files:
        if st != "removed" and os.path.islink(os.path.join(head, p)):
            errs.append("%s: a symbolic link" % p)
    errs += filerule.check_files([(p, s) for p, s in files if not os.path.islink(os.path.join(head, p))], reader)
    # free sources from the default branch
    try:
        hosts, e = hookscheck.free_hosts(_read(base, "free-sources.toml").decode("utf-8"))
        errs += e
    except (OSError, RegError, UnicodeDecodeError) as e:
        hosts = set()
        errs.append("free-sources.toml: %s" % e)
    # every entry of the head, for the id check
    texts = {}
    cdir = os.path.join(head, "cores")
    for n in sorted(os.listdir(cdir)) if os.path.isdir(cdir) else []:
        if n.endswith(".toml") and not os.path.islink(os.path.join(cdir, n)):
            texts[ENTRY + n] = _read(head, ENTRY + n).decode("utf-8", "replace")
    ents, e = entrymod.validate_set(texts)
    changed = [p for p, s in files if s != "removed" and p.startswith(ENTRY) and p.endswith(".toml") and p.count("/") == 1]
    errs += [x for x in e if any(x.startswith(c + ":") for c in changed)]
    for p, s in files:
        if p.startswith(ENTRY) and p.endswith(".toml.sig") and s != "removed":
            if not os.path.exists(os.path.join(head, p[:-4])):
                errs.append("%s: a signature without its entry" % p)
    for p in changed:
        d = ents.get(p)
        if d is None:
            continue
        for part in entrymod.parts_of(d):
            t = d[part]
            where = "%s [%s]" % (p, part)
            ue = urlrule.check(t["url"], d["repository"], d["kind"])
            errs += ["%s: %s" % (where, x) for x in ue]
            if ue or offline:
                continue
            try:
                data = fetch(t["url"])
            except RegError as ex:
                errs.append("%s: %s" % (where, ex))
                continue
            ve = download.verify(data, t["size"], t["sha256"])
            errs += ["%s: %s" % (where, x) for x in ve]
            if ve or d["kind"] != "core":
                continue
            hooks, ce = corcheck.check(data, d["id"], t["version"], part)
            errs += ["%s: %s" % (where, x) for x in ce]
            errs += ["%s: %s" % (where, x) for x in hookscheck.check_hooks(hooks, hosts)]
    return errs


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--head", required=True)
    ap.add_argument("--base", required=True)
    ap.add_argument("--files", required=True)
    ap.add_argument("--offline", action="store_true", help="no downloads (S3, S5, S6 skipped)")
    a = ap.parse_args(argv)
    with open(a.files) as f:
        files = [(x["filename"], x["status"]) for x in json.load(f)]
    errs = check(a.head, a.base, files, offline=a.offline)
    for e in errs:
        print("FAIL " + e)
    print("%d finding(s)" % len(errs))
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
