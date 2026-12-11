#!/usr/bin/env python3
"""Way 2 (T239.4 D13): merge a pull request by itself when mergepolicy says so; otherwise leave it for Alex (exit 0, the reasons printed).
Usage: mergepr.py --head DIR --base DIR --files changed.json --author LOGIN --number N --sha HEAD_SHA [--dry-run]
Environment: GITHUB_REPOSITORY, and GH_TOKEN for `gh pr merge`. The merge is pinned to the head sha the checks ran on."""
import argparse
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mergepolicy  # noqa: E402
from common import repo_slug  # noqa: E402


def _opt(root, rel):
    p = os.path.join(root, rel)
    if os.path.islink(p) or not os.path.isfile(p):
        return None
    with open(p, "rb") as f:
        return f.read()


def gather(head, base, files):
    ids = sorted({m.group(1) for p, _ in files for m in (mergepolicy.ENTRY_RE.match(p) or mergepolicy.SIG_RE.match(p),) if m})
    base_entries, head_entries = {}, {}
    for cid in ids:
        b = _opt(base, "cores/%s.toml" % cid)
        base_entries[cid] = b.decode("utf-8", "replace") if b is not None else None
        e, s = _opt(head, "cores/%s.toml" % cid), _opt(head, "cores/%s.toml.sig" % cid)
        if e is not None:
            head_entries[cid] = (e, s)
    return base_entries, head_entries


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    for k in ("head", "base", "files", "author", "number", "sha"):
        ap.add_argument("--" + k, required=True)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--checks-red", action="store_true", help="the checks job did not pass")
    a = ap.parse_args(argv)
    with open(a.files) as f:
        files = [(x["filename"], x["status"]) for x in json.load(f)]
    mt = _opt(a.base, "maintainers.toml")
    maint, errs = mergepolicy.parse_maintainers(mt.decode("utf-8") if mt is not None else "")
    be, he = gather(a.head, a.base, files)
    ok, why = mergepolicy.decide(a.author, files, maint, be, he, not a.checks_red)
    why = errs + why
    if why:
        print("WAIT for Alex:")
        for w in why:
            print("  - " + w)
        return 0
    print("MERGE %s by %s" % (a.number, a.author))
    if a.dry_run:
        return 0
    if not re.match(r"^\d+$", a.number) or not re.match(r"^[0-9a-f]{40}$", a.sha):
        print("bad number or sha")
        return 1
    r = subprocess.run(["gh", "pr", "merge", a.number, "--squash", "--match-head-commit", a.sha, "-R", repo_slug()])
    return r.returncode


if __name__ == "__main__":
    sys.exit(main())
