"""The URL rule (T239.4.1 S4): an entry's file is a release asset of the entry's own repository, and never a .cfw or .ue2."""
import re
from urllib.parse import urlsplit

SEG_RE = re.compile(r"^[A-Za-z0-9._+~-]+$")
FORBIDDEN_EXT = (".cfw", ".ue2")
EXT_OF_KIND = {"core": ".cor", "host": ".txu"}


def check(url, repository, kind="core"):
    """Error lines for `url`, empty = pass."""
    if not isinstance(url, str):
        return ["url: not a string"]
    u = urlsplit(url)
    if u.scheme != "https" or u.hostname != "github.com" or u.port is not None or u.username or u.password:
        return ["url: must be https://github.com/%s/releases/download/<tag>/<file>" % repository]
    if u.query or u.fragment:
        return ["url: no query or fragment"]
    seg = u.path.split("/")
    if len(seg) != 7 or seg[0] != "" or seg[3] != "releases" or seg[4] != "download":
        return ["url: not a release asset path (/owner/repo/releases/download/<tag>/<file>)"]
    if (seg[1] + "/" + seg[2]).lower() != repository.lower():
        return ["url: repository %s/%s is not the entry's own repository %s" % (seg[1], seg[2], repository)]
    if not (SEG_RE.match(seg[5]) and SEG_RE.match(seg[6])) or seg[5] in (".", "..") or seg[6] in (".", ".."):
        return ["url: tag or file name has characters outside A-Z a-z 0-9 . _ + ~ -"]
    low = seg[6].lower()
    for ext in FORBIDDEN_EXT:
        if low.endswith(ext):
            return ["url: %s files are not in the registry" % ext]
    want = EXT_OF_KIND.get(kind)
    if want and not low.endswith(want):
        return ["url: an entry of the kind %s names a %s file, not %s" % (kind, want, seg[6])]
    return []
