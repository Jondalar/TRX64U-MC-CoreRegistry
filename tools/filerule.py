"""The binary-file rule (T239.4.1 S7): a pull request adds no binary file; the registry holds text."""
import os

BINARY_EXT = {".cor", ".txu", ".txp", ".cfw", ".ue2", ".bit", ".bin", ".rom", ".crt", ".prg", ".d64", ".g64", ".d71", ".d81", ".t64",
              ".tap", ".sid", ".img", ".adf", ".hdf", ".dsk", ".atr", ".zip", ".gz", ".tgz", ".xz", ".7z", ".rar", ".tar", ".png",
              ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".pdf", ".exe", ".dll", ".so", ".dylib", ".o", ".a", ".class", ".jar", ".wasm"}


def check_file(path, data=None):
    """Error lines for one added or changed file: by extension, and when its bytes are given, by content (a NUL byte or invalid UTF-8)."""
    ext = os.path.splitext(path)[1].lower()
    if ext in BINARY_EXT:
        return ["%s: binary file (%s); the registry holds text only, the file belongs in a release of the core's repository" % (path, ext)]
    if data is not None:
        if b"\0" in data:
            return ["%s: binary content (a NUL byte)" % path]
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            return ["%s: not UTF-8 text" % path]
    return []


def check_files(files, reader=None):
    """files: [(path, status)]; reader(path) -> bytes or None, for the head's content. A removed file is no addition."""
    errs = []
    for path, status in files:
        if status == "removed":
            continue
        errs += check_file(path, reader(path) if reader else None)
    return errs
