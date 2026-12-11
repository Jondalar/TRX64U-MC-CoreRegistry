"""The hooks check (T239.4.1 S6): the command list of T239.4 D11 (`mkdir`, `write`, `copy`, `ask`, `fetch`, `cfg set`), every path inside
the core's folder, a ROM `fetch` URL only from a host on the free-sources list. No loops and no variables: a hook is a list of steps
`[[step]]` with a `do`, nothing else at the top.
The field names of a step are the proposal of T239.4.3 §3 (path, text, from, to, url, page, rom, sha256); the T239.4.3 spec has not fixed them,
so the tables below are the one place to change."""
import re
import tomllib
from urllib.parse import urlsplit

# command -> {key: required}. A key outside the table is refused. The field names are the proposal of T239.4.3 §3.
COMMANDS = {
    "mkdir": {"path": True},
    "write": {"path": True, "text": True},
    "copy": {"from": True, "to": True},
    "ask": {"text": True},
    "fetch": {"rom": True, "page": True, "to": False, "url": False, "sha256": False},
    "cfg set": {"key": True, "value": True},
}
PATH_KEYS = ("path", "from", "to")
PATH_MAX = 100                       # coreapp/src/instfiles.h: the longest path of an installed file
SHA_RE = re.compile(r"[0-9a-f]{64}")


def free_hosts(text):
    """(set of lower-case host names, errors) of free-sources.toml: [[source]] tables with a `host`. An empty file is an empty list."""
    try:
        d = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        return set(), ["free-sources.toml: not valid TOML: %s" % e]
    errs, hosts = [], set()
    for k in d:
        if k != "source":
            errs.append("free-sources.toml: unknown key '%s'" % k)
    srcs = d.get("source", [])
    if not isinstance(srcs, list):
        return set(), errs + ["free-sources.toml: `source` must be an array of tables"]
    for i, s in enumerate(srcs):
        h = s.get("host") if isinstance(s, dict) else None
        if not (isinstance(h, str) and re.fullmatch(r"[a-z0-9.-]+", h.lower()) and "." in h):
            errs.append("free-sources.toml: source %d has no valid `host`" % (i + 1))
        else:
            hosts.add(h.lower())
    return hosts, errs


def path_error(p):
    """Why a path leaves the core's folder, or None."""
    if not isinstance(p, str) or not p:
        return "empty or not a string"
    if len(p) > PATH_MAX:
        return "longer than %d characters" % PATH_MAX
    if p.startswith("/") or p.startswith("\\") or "\\" in p or ":" in p:
        return "absolute or on another medium"
    if any(ord(c) < 32 for c in p):
        return "control character"
    segs = p.split("/")
    if ".." in segs or "." in segs or "" in segs:
        return "'.', '..' or an empty segment"
    return None


def _step_lines(text, count):
    """The line of each step. [[step]] headers give their own lines; for an inline array (`step = [...]`) every step gets the line of the key."""
    hdr = [i + 1 for i, ln in enumerate(text.splitlines()) if re.match(r"^\s*\[\[\s*step\s*\]\]", ln)]
    if len(hdr) == count:
        return hdr
    key = next((i + 1 for i, ln in enumerate(text.splitlines()) if re.match(r"^\s*step\s*=", ln)), 1)
    return [key] * count


def check(record, text, hosts):
    """Error lines for one hook. `record` names it ("record 9 (pre hook)")."""
    try:
        d = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        return ["%s: not valid TOML: %s" % (record, e)]
    errs = []
    for k in d:
        if k != "step":
            errs.append("%s: top-level key '%s': a hook holds [[step]] tables only (no variables)" % (record, k))
    steps = d.get("step", [])
    if not isinstance(steps, list) or not all(isinstance(s, dict) for s in steps):
        return errs + ["%s: `step` must be an array of tables" % record]
    lines = _step_lines(text, len(steps))
    for n, s in enumerate(steps):
        at = "%s, line %d (step %d)" % (record, lines[n], n + 1)
        cmd = s.get("do")
        if not isinstance(cmd, str) or cmd not in COMMANDS:
            errs.append("%s: unknown command %r (the list: %s)" % (at, cmd, ", ".join(COMMANDS)))
            continue
        allowed = COMMANDS[cmd]
        for k in s:
            if k == "do":
                continue
            if k not in allowed:
                errs.append("%s: %s has no key '%s' (keys: %s)" % (at, cmd, k, ", ".join(allowed)))
            elif not isinstance(s[k], (str, int, bool)):
                errs.append("%s: key '%s' is not a plain value" % (at, k))
        for k, needed in allowed.items():
            if needed and k not in s:
                errs.append("%s: %s needs '%s'" % (at, cmd, k))
        for k in PATH_KEYS:
            if k in s:
                why = path_error(s[k])
                if why:
                    errs.append("%s: %s '%s' leaves the core's folder: %s" % (at, k, s[k], why))
        if cmd == "fetch" and "url" in s:
            u = urlsplit(s["url"]) if isinstance(s["url"], str) else None
            if u is None or u.scheme != "https" or not u.hostname:
                errs.append("%s: fetch url must be https" % at)
            elif u.hostname.lower() not in hosts:
                errs.append("%s: fetch url host '%s' is not on the free-sources list" % (at, u.hostname))
            if not (isinstance(s.get("sha256"), str) and SHA_RE.fullmatch(s["sha256"])):
                errs.append("%s: fetch with a url needs its sha256 (64 lowercase hex)" % at)
    return errs


def check_hooks(hooks, hosts):
    """hooks: {"pre": text, "post": text} as corhooks.read gives them."""
    from corhooks import HOOK_RECORDS
    errs = []
    for t, w in HOOK_RECORDS.items():
        if w in hooks:
            errs += check("record %d (%s hook)" % (t, w), hooks[w], hosts)
    return errs
