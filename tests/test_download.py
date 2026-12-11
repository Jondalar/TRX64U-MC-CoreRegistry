import hashlib
import unittest

import download
from common import RegError


class DownloadTest(unittest.TestCase):
    def test_s3_matching_file_passes(self):
        d = b"abc" * 100
        self.assertEqual(download.verify(d, 300, hashlib.sha256(d).hexdigest()), [])

    def test_s3_wrong_values_show_both(self):
        d = b"abc"
        errs = download.verify(d, 4, "0" * 64)
        self.assertEqual(len(errs), 2)
        self.assertIn("the entry says 4, the file has 3", errs[0])
        self.assertIn("the entry says %s, the file has %s" % ("0" * 64, hashlib.sha256(d).hexdigest()), errs[1])

    def test_the_size_limit_is_enforced(self):
        import io
        import unittest.mock as mock

        class Resp(io.BytesIO):
            def __init__(self, data, length=None):
                super().__init__(data)
                self.headers = {} if length is None else {"Content-Length": str(length)}

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def opener(resp):
            op = mock.Mock()
            op.open.return_value = resp
            return mock.Mock(return_value=op)
        with mock.patch("download.urllib.request.build_opener", opener(Resp(b"x" * 11))):
            with self.assertRaises(RegError) as c:
                download.fetch("https://github.com/o/r/releases/download/v/a.cor", limit=10)
            self.assertIn("more than the 10", str(c.exception))
        with mock.patch("download.urllib.request.build_opener", opener(Resp(b"x", length=999))):
            with self.assertRaises(RegError) as c:
                download.fetch("https://github.com/o/r/releases/download/v/a.cor", limit=10)
            self.assertIn("999 bytes", str(c.exception))
        with mock.patch("download.urllib.request.build_opener", opener(Resp(b"x" * 10, length=10))):
            self.assertEqual(download.fetch("https://github.com/o/r/releases/download/v/a.cor", limit=10), b"x" * 10)

    def test_redirect_only_to_github_hosts(self):
        h = download._Redirect()
        import urllib.error
        for u in ("https://evil.example/x", "http://github.com/x", "https://githubusercontent.com.evil.example/x"):
            with self.assertRaises(urllib.error.HTTPError):
                h.redirect_request(None, None, 302, "Found", {}, u)

    def test_fetch_refuses_a_local_scheme(self):
        with self.assertRaises((RegError, ValueError)):
            download.fetch("file:///etc/passwd")


if __name__ == "__main__":
    unittest.main()
