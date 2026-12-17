"""The .cor check (T239.4.1 S5): `cor_pack.py check` of the newest SDK release (tools/sdktools.py, T321 S1), then the entry's id, version and
part against the manifest. The SDK's parse_large compares a large core's bitstream with IDCODE_XC7A50T only (read in the SDK's cor_pack); this
module sets the part's IDCODE for the duration of the call. When MultiCore's cor_pack takes the part (T239.4.4 P4), this workaround falls away.
cor_pack reads and checks the hooks records 9 and 10 itself; corhooks reads them beside it for hookscheck."""
import contextlib

import corhooks
import sdktools
from common import IDCODE_MASK, PARTS


def cor_pack():
    """The SDK's cor_pack module (loaded once per process; raises sdktools.SdkError when the SDK cannot be had)."""
    return sdktools.load()


@contextlib.contextmanager
def _part(cp, part):
    old = cp.IDCODE_XC7A50T
    cp.IDCODE_XC7A50T = PARTS[part]["idcode"]       # the name says 50T; the constant is what parse_large compares against
    try:
        yield
    finally:
        cp.IDCODE_XC7A50T = old


def check(blob, entry_id, version, part):
    """(hooks {"pre","post"}, errors) for the bytes of a .cor that an entry lists under `part` ('t50' or 't100').
    A file that makes the readers raise (struct.error, UnicodeDecodeError, ...) is a finding naming the exception, never a crash.
    An SDK that cannot be had raises sdktools.SdkError: that is no finding about the file."""
    cp = cor_pack()
    try:
        return _check(cp, blob, entry_id, version, part)
    except Exception as e:      # the input is arbitrary bytes from the internet: fail closed with a named finding
        return {}, ["cor: unreadable file (%s: %s)" % (type(e).__name__, str(e)[:120])]


def _check(cp, blob, entry_id, version, part):
    try:
        hooks, errs = corhooks.read(blob)
    except corhooks.CorFormat as e:
        return {}, ["cor: %s" % e]
    try:
        with _part(cp, part):
            m, _ = cp.parse(blob)
    except cp.CorError as e:
        return hooks, ["cor_pack check: %s" % e] + errs
    if m.get("kind") != cp.KIND_LARGE:
        errs.append("cor: not a large core (kind %r); the registry lists large cores" % m.get("kind"))
    if m.get("id") != entry_id:
        errs.append("cor: manifest id '%s' differs from the entry's id '%s'" % (m.get("id"), entry_id))
    if m.get("version") != version:
        errs.append("cor: manifest version '%s' differs from the entry's version '%s'" % (m.get("version"), version))
    try:
        idc = int(m.get("idcode", ""), 16)
    except ValueError:
        idc = None
    if idc is None or (idc ^ PARTS[part]["idcode"]) & IDCODE_MASK:
        errs.append("cor: manifest IDCODE %s is not the part %s (%08x)" % (m.get("idcode"), part, PARTS[part]["idcode"]))
    if m.get("fpga") != PARTS[part]["fpga"]:
        errs.append("cor: manifest fpga '%s' is not %s" % (m.get("fpga"), PARTS[part]["fpga"]))
    return hooks, errs
