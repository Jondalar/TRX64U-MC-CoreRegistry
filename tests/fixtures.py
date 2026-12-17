"""Synthetic .cor files and entries for the tests. No real bitstream: full_bit builds a configuration data of the right shape
(as MultiCore's tools/test_cor_pack.py does)."""
import json
import os
import struct

import corcheck
import corhooks
from common import PARTS

cp = corcheck.cor_pack()          # the SDK's (tools/sdktools.py; the tests read the tarball in REGISTRY_SDK_TARBALL, tests/__init__.py)


def full_bit(idcode, axss=0x553525D3, frames=300):
    def w(*v):
        return b"".join(struct.pack(">I", x) for x in v)
    hdr = cp.BIT_MAGIC
    for key, txt in zip(b"abcd", (b"top;UserID=0XFFFFFFFF;Version=2024.1\0", b"7a50tfgg484\0", b"2026/10/25\0", b"12:00:00\0")):
        hdr += bytes([key]) + struct.pack(">H", len(txt)) + txt
    cfg = w(0xFFFFFFFF, 0xFFFFFFFF, 0x000000BB, 0x11220044, 0xFFFFFFFF, 0xFFFFFFFF, 0xAA995566, 0x20000000,
            0x30008001, 0, 0x30018001, idcode)
    cfg += w(0x3001A001, axss)
    cfg += w(0x30004000, 0x50000000 | frames) + b"".join(struct.pack(">I", (i * 2654435761) & 0xFFFFFFFF) for i in range(frames))
    cfg += w(0x30008001, 0x0000000D, 0x20000000, 0x20000000)
    return hdr + b"e" + struct.pack(">I", len(cfg)) + cfg


def make_cor(cid="demo", version="1.0.0", part="t50", bit_part=None, pre=None, post=None, manifest_edit=None, desc=None):
    """A large .cor for `part` (its manifest says that part); `bit_part` puts another part's bitstream inside (a lying file).
    pre/post: hook TOML texts, packed by cor_pack as records 9 and 10 (announced in the manifest, "records": 1)."""
    bp = bit_part or part
    bit = full_bit(PARTS[bp]["idcode"])
    app = bytes((i * 7 + 3) & 0xFF for i in range(4096))
    old = cp.IDCODE_XC7A50T
    cp.IDCODE_XC7A50T = PARTS[bp]["idcode"]       # pack_large compares the bitstream with IDCODE_XC7A50T only (corcheck._part)
    try:
        blob = cp.pack_large(cid, "Demo", version, bit, app, fpga=PARTS[part]["fpga"], desc=desc,
                             pre=None if pre is None else pre.encode(), post=None if post is None else post.encode())
    finally:
        cp.IDCODE_XC7A50T = old
    if not manifest_edit:
        return blob
    recs = corhooks.split(blob)
    m = json.loads(recs[0][1])
    manifest_edit(m)
    recs[0] = (1, json.dumps(m, sort_keys=True, separators=(",", ":")).encode())
    return corhooks.join(recs)


def entry_text(cid="demo", kind="core", state="maintained", maintainer="alice", repo="alice/demo", parts=None, **over):
    """An entry file. parts: {"t50": {...overrides}}; default one valid t50 table."""
    parts = {"t50": {}} if parts is None else parts
    d = {"id": cid, "name": "Demo core", "kind": kind, "state": state, "maintainer": maintainer, "repository": repo}
    d.update(over)
    out = []
    for k, v in d.items():
        if v is not None:
            out.append("%s = %s" % (k, json.dumps(v)))
    for p, ov in parts.items():
        t = {"version": "1.0.0", "url": "https://github.com/%s/releases/download/v1/%s.cor" % (repo, cid), "size": 1000,
             "sha256": "a" * 64, "idcode": "%08x" % PARTS[p]["idcode"]}
        t.update(ov)
        out.append("\n[%s]" % p)
        for k, v in t.items():
            if v is not None:
                out.append("%s = %s" % (k, json.dumps(v)))
    return "\n".join(out) + "\n"


def desc_with_windows():
    """A compiled description record with [[window]] tables: MultiCore's tests/coreapp/golden/desc_keys.toml compiled with MultiCore's descrec."""
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "desc_keys.hex")) as f:
        return bytes.fromhex(f.read().strip())
