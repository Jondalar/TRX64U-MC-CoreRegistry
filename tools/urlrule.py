"""The URL rule (T239.4.1 S4): an entry's file is a release asset of the entry's own repository, and never a .cfw or .ue2.
The whole URL must match https://github.com/<owner>/<repo>/releases/download/<tag>/<file>; a tag with a slash is not supported."""
import re

from common import OWNER_PAT, REPO_PAT

SEG = r"(?!\.{1,2}(?:/|\Z))[A-Za-z0-9._+~-]{1,200}"
URL_RE = re.compile(r"https://github\.com/(%s)/(%s)/releases/download/(%s)/(%s)" % (OWNER_PAT, REPO_PAT, SEG, SEG))
FORBIDDEN_EXT = (".cfw", ".ue2")
EXT_OF_KIND = {"core": ".cor", "host": ".txu"}


def check(url, repository, kind="core"):
    """Error lines for `url`, empty = pass."""
    if not isinstance(url, str):
        return ["url: not a string"]
    m = URL_RE.fullmatch(url)
    if not m:
        return ["url: must be exactly https://github.com/%s/releases/download/<tag>/<file> (no query, no slash in the tag, only A-Z a-z 0-9 . _ + ~ -)" % repository]
    owner, repo, _tag, name = m.groups()
    if (owner + "/" + repo).lower() != repository.lower():
        return ["url: repository %s/%s is not the entry's own repository %s" % (owner, repo, repository)]
    low = name.lower()
    for ext in FORBIDDEN_EXT:
        if low.endswith(ext):
            return ["url: %s files are not in the registry" % ext]
    want = EXT_OF_KIND.get(kind)
    if want and not low.endswith(want):
        return ["url: an entry of the kind %s names a %s file, not %s" % (kind, want, name)]
    return []
