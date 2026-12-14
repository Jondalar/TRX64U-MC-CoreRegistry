"""`ssh-keygen -Y verify` of an entry against the maintainer's public key from maintainers.toml (T239.4 D13)."""
import re
import subprocess
import tempfile
import os

from common import BOT_PAT, MAX_SIG, SIG_NAMESPACE

KEY_RE = re.compile(r"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/=]+(?: [^\r\n]*)?$")
LOGIN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}|" + BOT_PAT)


ARMOR_RE = re.compile(rb"-----BEGIN SSH SIGNATURE-----\n(?:[A-Za-z0-9+/=]{1,76}\n){1,40}-----END SSH SIGNATURE-----\n?")


def armor_ok(data):
    """A .sig file: at most MAX_SIG bytes and exactly one armored SSH signature block, nothing before or after."""
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    return len(data) <= MAX_SIG and ARMOR_RE.fullmatch(data) is not None


def key_ok(key):
    return isinstance(key, str) and "\n" not in key and bool(KEY_RE.fullmatch(key.strip()))


def verify(entry, sig, login, key, namespace=SIG_NAMESPACE):
    """True when `sig` (the text of cores/<id>.toml.sig) is a valid signature of the bytes `entry` by `key` under the principal `login`."""
    if not (LOGIN_RE.fullmatch(login or "") and key_ok(key) and armor_ok(sig)):
        return False
    parts = key.strip().split(" ")
    with tempfile.TemporaryDirectory() as d:
        allowed = os.path.join(d, "allowed_signers")
        sigf = os.path.join(d, "entry.sig")
        with open(allowed, "w") as f:
            f.write('%s namespaces="%s" %s %s\n' % (login, namespace, parts[0], parts[1]))
        with open(sigf, "wb") as f:
            f.write(sig if isinstance(sig, bytes) else sig.encode())
        try:
            r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", allowed, "-I", login, "-n", namespace, "-s", sigf],
                               input=entry, capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return r.returncode == 0
