"""The merge decision of way 2 (T239.4.1 S8-S10, S12; T239.4 D13). Pure: the workflow gathers the facts, this module decides.
A pull request is merged by the workflow only when every condition holds; each failed one is a reason, and the pull request then waits for Alex.
maintainers.toml is read from the default branch, never from the pull request."""
import re
import tomllib

import entry as entrymod
import sigverify
from common import HOST_PREFIX, MAX_ENTRIES_PER_PR, MAX_ENTRY

ENTRY_RE = re.compile(r"cores/([a-z0-9][a-z0-9_-]{0,39})\.toml")
SIG_RE = re.compile(r"cores/([a-z0-9][a-z0-9_-]{0,39})\.toml\.sig")


def parse_maintainers(text):
    """({lower-case login: {"cores": set, "key": str}}, errors)."""
    try:
        d = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        return {}, ["maintainers.toml: not valid TOML: %s" % e]
    out, errs = {}, []
    for k in d:
        if k != "maintainer":
            errs.append("maintainers.toml: unknown key '%s'" % k)
    for i, m in enumerate(d.get("maintainer", [])):
        login, cores, key = m.get("login"), m.get("cores"), m.get("key")
        if not (isinstance(login, str) and entrymod.LOGIN_RE.fullmatch(login)) or not (isinstance(cores, list) and all(isinstance(c, str) for c in cores)) \
                or not sigverify.key_ok(key):
            errs.append("maintainers.toml: maintainer %d needs login, cores (list of ids) and a public key" % (i + 1))
            continue
        if login.lower() in out:
            errs.append("maintainers.toml: login %s twice" % login)
            continue
        out[login.lower()] = {"cores": set(cores), "key": key.strip()}
    return out, errs


def decide(author, files, maintainers, base_entries, head_entries, checks_green, verify=sigverify.verify):
    """(merge: bool, reasons: [str]).
    files: [(path, status)] of the pull request (status added|modified|removed|renamed...);
    maintainers: parse_maintainers(base text)[0]; base_entries: {id: text or None} on the default branch;
    head_entries: {id: (entry bytes, sig bytes or None)} as the pull request has them."""
    why = []
    if not checks_green:
        why.append("the checks are not green")
    if not files:
        why.append("the pull request changes no file")
    ids = []
    for path, status in files:
        m = ENTRY_RE.fullmatch(path) or SIG_RE.fullmatch(path)
        if not m:
            why.append("%s changes (only Alex merges anything but cores/<id>.toml and its .sig; maintainers.toml and free-sources.toml included)" % path)
            continue
        if status not in ("added", "modified"):
            why.append("%s is %s (only added or modified entries merge by themselves)" % (path, status))
        if m.group(1) not in ids:
            ids.append(m.group(1))
    if len(ids) > MAX_ENTRIES_PER_PR:
        why.append("%d entries in one pull request (at most %d merge by themselves)" % (len(ids), MAX_ENTRIES_PER_PR))
    me = maintainers.get((author or "").lower())
    if me is None:
        why.append("author %s is not in maintainers.toml" % author)
    for cid in ids:
        paths = {p for p, _ in files}
        if "cores/%s.toml" % cid not in paths or "cores/%s.toml.sig" % cid not in paths:
            why.append("%s: entry and signature must both be in the pull request" % cid)
            continue
        if cid.startswith(HOST_PREFIX):
            why.append("%s: an entry of the kind host is Alex's" % cid)
        head = head_entries.get(cid)
        if head is None or head[1] is None:
            why.append("%s: no entry or no signature to read" % cid)
            continue
        if len(head[0]) > MAX_ENTRY or not sigverify.armor_ok(head[1]):
            why.append("%s: entry over %d bytes, or the .sig is not exactly one armored signature of at most 2048 bytes" % (cid, MAX_ENTRY))
            continue
        d, errs = entrymod.parse(head[0].decode("utf-8", "replace"), cid)
        if d is None:
            why.append("%s: the entry does not parse" % cid)
            continue
        if d.get("kind") != "core" or d.get("id") != cid:
            why.append("%s: kind %r (only kind core merges by itself)" % (cid, d.get("kind")))
        base = base_entries.get(cid)
        if base is not None:
            b, _ = entrymod.parse(base, cid)
            if b is None or b.get("kind") != "core":
                why.append("%s: the entry on the default branch is of kind %r" % (cid, (b or {}).get("kind")))
            if b is not None and str(b.get("maintainer", "")).lower() != (author or "").lower():
                why.append("%s: the entry's maintainer is %s, not %s" % (cid, (b or {}).get("maintainer"), author))
        if str(d.get("maintainer", "")).lower() != (author or "").lower():
            why.append("%s: the new entry names maintainer %s, not %s" % (cid, d.get("maintainer"), author))
        if me is None:
            continue
        if cid not in me["cores"]:
            why.append("%s: not one of %s's cores in maintainers.toml" % (cid, author))
            continue
        if not verify(head[0], head[1], author, me["key"]):
            why.append("%s: the signature does not verify against %s's key" % (cid, author))
    return (not why), why
