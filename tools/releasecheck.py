"""The release rule (Alex, 2026-12-14: "Only releases go into the registry. No pre-release stuff."): the release an entry's url points into must be a
published full release - it exists, is not a draft and not a pre-release. Read-only GET of repos/<owner>/<repo>/releases/tags/<tag>."""
import json
import os
import urllib.error
import urllib.parse
import urllib.request

from common import RegError

API = "https://api.github.com"


def lookup(owner, repo, tag, base=API):
    """The release object, or None when the tag has no release. The run's token (GH_TOKEN) is sent when set; a public repository reads without it."""
    hdr = {"Accept": "application/vnd.github+json", "User-Agent": "registry-check"}
    tok = os.environ.get("GH_TOKEN", "")
    if tok:
        hdr["Authorization"] = "Bearer " + tok
    url = "%s/repos/%s/%s/releases/tags/%s" % (base, owner, repo, urllib.parse.quote(tag, safe=""))
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=hdr), timeout=60) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise RegError("%s/%s: release lookup failed: HTTP %d" % (owner, repo, e.code))
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise RegError("%s/%s: release lookup failed: %s" % (owner, repo, e))


def check(eid, owner, repo, tag, release=lookup):
    """Error lines for the release of `tag`, empty = a published full release."""
    rel = release(owner, repo, tag)
    if rel is None:
        return ["%s: %s has no published release in %s/%s; the registry takes full releases only" % (eid, tag, owner, repo)]
    if rel.get("draft") or rel.get("prerelease"):
        return ["%s: %s is a pre-release (or draft); the registry takes full releases only" % (eid, tag)]
    return []
