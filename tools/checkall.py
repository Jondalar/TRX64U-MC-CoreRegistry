#!/usr/bin/env python3
"""Every entry of cores/ through the pull request check (tools/checkpr.py), one entry at a time, as if each were changed: the release lookup,
the download with size and SHA-256, and for a core the .cor check of the newest SDK release (tools/sdktools.py) and the hooks check (T321 S1).
One PASS or FAIL line per entry; exit 1 when any entry fails.

    python3 -I tools/checkall.py [--root DIR]     DIR: a checkout of this repository (default: the one this file is in)
"""
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import checkpr  # noqa: E402
import entry as entrymod  # noqa: E402
from common import safe  # noqa: E402


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    a = ap.parse_args(argv)
    cdir = os.path.join(a.root, "cores")
    names = sorted(n for n in os.listdir(cdir) if n.endswith(".toml"))
    bad = 0
    for n in names:
        p = "cores/" + n
        errs = checkpr.check(a.root, a.root, [(p, "modified")])
        if errs:
            bad += 1
            for e in errs:
                print("FAIL %s: %s" % (p, safe(e)))
            continue
        with open(os.path.join(cdir, n), encoding="utf-8") as f:
            d, _ = entrymod.validate(f.read(), p)
        print("PASS %s:%s" % (p, "".join(" [%s] %s %s" % (k, d[k]["version"], d[k]["url"].rsplit("/", 2)[-2]) for k in entrymod.parts_of(d))))
    print("%d entries, %d fail" % (len(names), bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.path[:] = [p for p in sys.path if p != HERE]      # as checkpr.py: no later import looks into tools/
    sys.exit(main())
