"""The .cor check (T239.4.1 S5): `cor_pack.py check` of the newest SDK release (tools/sdktools.py, T321 S1), then the entry's id, version and
part against the manifest. The SDK's code runs in a child process without the caller's secrets (tools/sdkchild.py, op cor_check); this module
gets the manifest back as JSON. The SDK's parse_large compares a large core's bitstream with IDCODE_XC7A50T only; the child sets that constant
to the part's IDCODE for the call. When MultiCore's cor_pack takes the part (T239.4.4 P4), this workaround falls away.
cor_pack reads and checks the hooks records 9 and 10 itself; corhooks reads them beside it for hookscheck."""
import corhooks
import sdktools
from common import IDCODE_MASK, PARTS


def check(blob, entry_id, version, part):
    """(hooks {"pre","post"}, errors) for the bytes of a .cor that an entry lists under `part` ('t50' or 't100').
    A file that makes the readers raise (struct.error, UnicodeDecodeError, ...) is a finding naming the exception, never a crash.
    An SDK that cannot be had, or a child that gives no result, raises sdktools.SdkError: that is no finding about the file."""
    sdktools.ready()
    try:
        return _check(blob, entry_id, version, part)
    except sdktools.SdkError:
        raise
    except Exception as e:      # the input is arbitrary bytes from the internet: fail closed with a named finding
        return {}, ["cor: unreadable file (%s: %s)" % (type(e).__name__, str(e)[:120])]


def _check(blob, entry_id, version, part):
    try:
        hooks, errs = corhooks.read(blob)
    except corhooks.CorFormat as e:
        return {}, ["cor: %s" % e]
    try:
        r = sdktools.call("cor_check", blob, idcode=PARTS[part]["idcode"])
    except sdktools.ToolError as e:      # the SDK's reader raised
        return {}, ["cor: unreadable file (%s: %s)" % (e.kind, e.text[:120])]
    if "cor_error" in r:
        return hooks, ["cor_pack check: %s" % r["cor_error"]] + errs
    m = r["manifest"]
    if m.get("kind") != r["kind_large"]:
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
