#!/usr/bin/env python3
"""Way 2 (T239.4 D13), the decision only: reads the facts, asks mergepolicy, writes `merge=true` or `merge=false` to --output (a $GITHUB_OUTPUT file).
The merge itself is a separate workflow job with the write token (`gh pr merge --squash --match-head-commit`); this script holds no token.
A pull request that waits for the team ends with exit 0 and the reasons printed.
Usage: mergepr.py --head DIR --base DIR --files changed.json --author LOGIN --base-ref REF --default-branch REF [--output FILE] [--checks-red]"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mergepolicy  # noqa: E402
from common import MAX_LIST, safe  # noqa: E402


def _opt(root, rel):
    p = os.path.join(root, rel)
    if os.path.islink(p) or not os.path.isfile(p):
        return None
    with open(p, "rb") as f:
        return f.read(1 << 20)


def _list(root, rel):
    """(text or None, errors) of maintainers.toml or core-ids.toml: a file over MAX_LIST bytes or not UTF-8 is an error, never read in part."""
    p = os.path.join(root, rel)
    if os.path.islink(p) or not os.path.isfile(p):
        return None, []
    with open(p, "rb") as f:
        b = f.read(MAX_LIST + 1)
    if len(b) > MAX_LIST:
        return None, ["%s: over %d bytes" % (rel, MAX_LIST)]
    try:
        return b.decode("utf-8"), []
    except UnicodeDecodeError:
        return None, ["%s: not UTF-8" % rel]


def gather(head, base, files, more_ids=()):
    """The entries of the pull request on both sides; `more_ids` (the ids its core-ids.toml adds) are read on the default branch too."""
    ids = sorted({m.group(1) for p, _ in files for m in (mergepolicy.ENTRY_RE.fullmatch(p) or mergepolicy.SIG_RE.fullmatch(p),) if m} | set(more_ids))
    base_entries, head_entries = {}, {}
    for cid in ids:
        b = _opt(base, "cores/%s.toml" % cid)
        base_entries[cid] = b.decode("utf-8", "replace") if b is not None else None
        e, s = _opt(head, "cores/%s.toml" % cid), _opt(head, "cores/%s.toml.sig" % cid)
        if e is not None:
            head_entries[cid] = (e, s)
    return base_entries, head_entries


def decide(head, base, files, author, base_ref, default_branch, checks_green=True):
    """(merge, reasons)."""
    why = []
    if base_ref != default_branch:
        why.append("the pull request targets %s, not the default branch %s" % (base_ref, default_branch))
    mt, errs = _list(base, "maintainers.toml")
    maint, e = mergepolicy.parse_maintainers(mt or "")
    errs += e
    ci, e = _list(base, mergepolicy.CORE_IDS)
    errs += e or ([] if ci is not None else ["%s: missing on the default branch" % mergepolicy.CORE_IDS])
    core_ids, e = mergepolicy.parse_core_ids(ci) if ci is not None else (None, [])
    errs += e
    texts, more = (ci, None), ()
    if any(p == mergepolicy.CORE_IDS for p, _ in files):
        hc, e = _list(head, mergepolicy.CORE_IDS)
        errs += ["the pull request's " + x for x in e]
        texts = (ci, hc)
        if hc is not None:
            more = sorted(set(mergepolicy.parse_core_ids(hc)[0]) - set(core_ids or {}))
    be, he = gather(head, base, files, more)
    ok, w = mergepolicy.decide(author, files, maint, be, he, checks_green, core_ids=core_ids, core_ids_texts=texts)
    why = errs + why + w
    return (not why), why


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    for k in ("head", "base", "files", "author", "base-ref", "default-branch"):
        ap.add_argument("--" + k, required=True)
    ap.add_argument("--output", help="a file the line merge=true|false is appended to ($GITHUB_OUTPUT)")
    ap.add_argument("--checks-red", action="store_true", help="the checks job did not pass")
    a = ap.parse_args(argv)
    try:
        with open(a.files) as f:
            files = [(x["filename"], x["status"]) for x in json.load(f)]
    except (OSError, ValueError, KeyError, TypeError):
        files = []
    ok, why = decide(a.head, a.base, files, a.author, a.base_ref, a.default_branch, not a.checks_red)
    if ok:
        print("MERGE by %s" % safe(a.author))
    else:
        print("WAIT for review:")
        for w in why:
            print("  - " + safe(w))
    if a.output:
        with open(a.output, "a") as f:
            f.write("merge=%s\n" % ("true" if ok else "false"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
