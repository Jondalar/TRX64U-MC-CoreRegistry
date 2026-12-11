"""The download check (T239.4.1 S3): the file an entry names has the entry's size and SHA-256."""
import hashlib
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from common import MAX_FILE, RegError


class _Redirect(urllib.request.HTTPRedirectHandler):
    """Release assets redirect to GitHub's asset hosts; follow https to those only."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        h = urlsplit(newurl)
        host = (h.hostname or "").lower()
        if h.scheme != "https" or not (host == "github.com" or host.endswith(".github.com") or host.endswith(".githubusercontent.com")):
            raise urllib.error.HTTPError(newurl, code, "redirect to %s refused" % host, headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url, limit=MAX_FILE, timeout=120):
    """The bytes behind `url`; refuses a file over `limit`."""
    if urlsplit(url).scheme != "https":
        raise RegError("%s: only https is downloaded" % url)
    op = urllib.request.build_opener(_Redirect)
    req = urllib.request.Request(url, headers={"User-Agent": "registry-check"})
    try:
        with op.open(req, timeout=timeout) as r:
            n = r.headers.get("Content-Length")
            if n is not None and n.isdigit() and int(n) > limit:
                raise RegError("%s: %s bytes, more than the %d the check reads" % (url, n, limit))
            data = r.read(limit + 1)
    except (urllib.error.URLError, OSError) as e:
        raise RegError("%s: download failed: %s" % (url, e))
    if len(data) > limit:
        raise RegError("%s: more than the %d bytes the check reads" % (url, limit))
    return data


def verify(data, size, sha256):
    """Error lines: both values shown."""
    errs = []
    if len(data) != size:
        errs.append("size: the entry says %d, the file has %d" % (size, len(data)))
    got = hashlib.sha256(data).hexdigest()
    if got != sha256:
        errs.append("sha256: the entry says %s, the file has %s" % (sha256, got))
    return errs
