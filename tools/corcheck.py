"""The .cor check (T239.4.1 S5): the vendored `cor_pack.py check`, then the entry's id, version and part against the manifest.
The vendored parse_large compares a large core's bitstream with IDCODE_XC7A50T only; this module sets the part's IDCODE for the duration of
the call. When MultiCore's cor_pack takes the part (T239.4.4 P4), renew tools/vendor and this workaround falls away.
cor_pack reads and checks the hooks records 9 and 10 itself; corhooks reads them beside it for hookscheck."""
import contextlib
import importlib
import os
import sys

import corhooks
from common import IDCODE_MASK, PARTS

_here = os.path.dirname(os.path.abspath(__file__))
_vendor = os.path.join(_here, "vendor")
if _vendor not in sys.path:
    sys.path.insert(0, _vendor)
cor_pack = importlib.import_module("cor_pack")


@contextlib.contextmanager
def _part(part):
    old = cor_pack.IDCODE_XC7A50T
    cor_pack.IDCODE_XC7A50T = PARTS[part]["idcode"]       # the vendored name says 50T; the constant is what parse_large compares against
    try:
        yield
    finally:
        cor_pack.IDCODE_XC7A50T = old


def check(blob, entry_id, version, part):
    """(hooks {"pre","post"}, errors) for the bytes of a .cor that an entry lists under `part` ('t50' or 't100').
    A file that makes the readers raise (struct.error, UnicodeDecodeError, ...) is a finding naming the exception, never a crash."""
    try:
        return _check(blob, entry_id, version, part)
    except Exception as e:      # the input is arbitrary bytes from the internet: fail closed with a named finding
        return {}, ["cor: unreadable file (%s: %s)" % (type(e).__name__, str(e)[:120])]


def _check(blob, entry_id, version, part):
    try:
        hooks, errs = corhooks.read(blob)
    except corhooks.CorFormat as e:
        return {}, ["cor: %s" % e]
    try:
        with _part(part):
            m, _ = cor_pack.parse(blob)
    except cor_pack.CorError as e:
        return hooks, ["cor_pack check: %s" % e] + errs
    if m.get("kind") != cor_pack.KIND_LARGE:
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
