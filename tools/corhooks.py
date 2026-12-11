"""The hooks records of a .cor: the ONE place that knows their layout (T239.4.4 proposal, to be swapped when its reader is built).
Record 9 is the pre hook, record 10 the post hook, each a TOML text; the manifest announces them as pre_size, pre_sha256, post_size, post_sha256.
The container is the one of cor_pack.py: "TRXCOR01", u32 length, then records of u32 type, u32 length, bytes, types strictly increasing."""
import hashlib
import json
import struct

MAGIC = b"TRXCOR01"
HOOK_RECORDS = {9: "pre", 10: "post"}


class CorFormat(Exception):
    pass


def split(blob):
    """[(type, bytes)] in file order; raises CorFormat on a broken container."""
    if len(blob) < 12 or blob[:8] != MAGIC:
        raise CorFormat("not a TRX64 core bundle (magic)")
    if struct.unpack("<I", blob[8:12])[0] != len(blob) - 12:
        raise CorFormat("length field does not match the file")
    out, p, last = [], 12, 0
    while p < len(blob):
        if p + 8 > len(blob):
            raise CorFormat("truncated record header")
        t, n = struct.unpack("<II", blob[p:p + 8])
        p += 8
        if t <= last or p + n > len(blob):
            raise CorFormat("record %d out of order or past the end of the file" % t)
        out.append((t, blob[p:p + n]))
        last = t
        p += n
    return out


def join(records):
    body = b"".join(struct.pack("<II", t, len(b)) + b for t, b in records)
    return MAGIC + struct.pack("<I", len(body)) + body


def read(blob):
    """(blob without the hooks records, {"pre": text, "post": text} for those present, errors).
    The vendored cor_pack refuses record types above 8, so corcheck hands it the stripped blob. Errors: a record the manifest does not announce
    or announces wrongly, an announced record that is absent, a hook that is not UTF-8."""
    recs = split(blob)
    rest = [(t, b) for t, b in recs if t not in HOOK_RECORDS]
    errs, hooks = [], {}
    try:
        m = json.loads(rest[0][1]) if rest and rest[0][0] == 1 else {}
    except ValueError:
        m = {}
    if not isinstance(m, dict):
        m = {}
    for t, b in recs:
        if t not in HOOK_RECORDS:
            continue
        w = HOOK_RECORDS[t]
        if m.get(w + "_size") != len(b) or m.get(w + "_sha256") != hashlib.sha256(b).hexdigest():
            errs.append("record %d (%s hook): size or SHA-256 differs from the manifest (%s_size, %s_sha256)" % (t, w, w, w))
        try:
            hooks[w] = b.decode("utf-8")
        except UnicodeDecodeError:
            errs.append("record %d (%s hook): not UTF-8 text" % (t, w))
    have = {HOOK_RECORDS[t] for t, _ in recs if t in HOOK_RECORDS}
    for w in HOOK_RECORDS.values():
        if w not in have and (w + "_size") in m:
            errs.append("manifest announces the %s hook (%s_size) but the file holds no such record" % (w, w))
    return join(rest), hooks, errs
