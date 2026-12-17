#!/usr/bin/env python3
"""The child process that runs the SDK's code for the .cor check (T321 S1). tools/sdktools.py starts it once per call
(`python3 -I -B tools/sdkchild.py`) with an environment that holds none of the caller's secrets; no registry process imports a module of the SDK.

Before any SDK module is imported, this process limits itself (registry code, run first):
  RLIMIT_NPROC 0       no fork, no thread, no program started: nothing of it runs on once it has given its result
  RLIMIT_FSIZE 0       no byte written to a regular file (SIGXFSZ ignored: a write fails with EFBIG); the result goes out through the stdout pipe
  PR_SET_NO_NEW_PRIVS  (Linux) a setuid program such as sudo gives no privilege
A step that fails stops the child with sdk_error, before any SDK code runs. The child can still create empty files, links and new names;
the callers keep every secret out of reach of those (README, "The SDK's tools").

stdin: one JSON line {"op", "root" (the unpacked SDK, its tools/ first on sys.path), "args"}, then the bytes of the file. stdout: one JSON object,
{"result": ...}, {"error": [type, text]} (an exception in the SDK's code) or {"sdk_error": text}. Whatever the SDK prints goes to stderr.

  facts       where cor_pack, descrec and libtab were loaded from, the host.toml descrec reads, BIT_MAGIC
  cor_check   cor_pack.parse with IDCODE_XC7A50T set to args.idcode (the SDK compares a large core's bitstream with that constant only):
              {"manifest", "kind_large"} or {"cor_error"}
  txu_read    the vendored txu_pack (tools/vendor, it imports the SDK's cor_pack): parse, verify, cor_pack.scan_config of the host part:
              {"version", "idcode"}, {"no_host": true} or {"refused"}
  pack_large, txu_pack   the SDK's writers, for the tests' inputs (tests/fixtures.py): {"blob": base64}
"""
import base64
import importlib.util
import json
import os
import signal
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
PR_SET_NO_NEW_PRIVS = 38


def harden():
    import resource
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
    if sys.platform.startswith("linux"):
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        u = ctypes.c_ulong
        if libc.prctl(ctypes.c_int(PR_SET_NO_NEW_PRIVS), u(1), u(0), u(0), u(0)) != 0:
            raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS)")


def unb64(s):
    return None if s is None else base64.b64decode(s)


def b64(b):
    return base64.b64encode(b).decode()


def txu_pack():
    """The vendored txu_pack; its `import cor_pack` finds the SDK's, loaded already."""
    if "txu_pack" not in sys.modules:
        spec = importlib.util.spec_from_file_location("txu_pack", os.path.join(HERE, "vendor", "txu_pack.py"))
        m = importlib.util.module_from_spec(spec)
        sys.modules["txu_pack"] = m
        spec.loader.exec_module(m)
    return sys.modules["txu_pack"]


def op_facts(cp, blob):
    return {"cor_pack": cp.__file__, "descrec": cp.descrec.__file__, "libtab": cp.libtab.__file__, "host_toml": cp.descrec.HOST_TOML_A,
            "bit_magic": cp.BIT_MAGIC.hex()}


def op_cor_check(cp, blob, idcode):
    cp.IDCODE_XC7A50T = idcode
    try:
        m, _ = cp.parse(blob)
    except cp.CorError as e:
        return {"cor_error": str(e)}
    return {"manifest": m, "kind_large": cp.KIND_LARGE}


def op_txu_read(cp, blob):
    T = txu_pack()
    try:
        m = T.parse(blob)
        T.verify(blob, m)
        hp = [q for q in m["parts"] if q["kind"] == T.KIND_HOST]
        if not hp:
            return {"no_host": True}
        idcode, _ = cp.scan_config(blob[hp[0]["off"]:hp[0]["off"] + hp[0]["size"]])
    except (T.TxuError, cp.CorError) as e:
        return {"refused": str(e)}
    return {"version": m["version"], "idcode": idcode}


def op_pack_large(cp, blob, idcode, cid, name, version, bit, app, fpga, desc=None, pre=None, post=None):
    cp.IDCODE_XC7A50T = idcode
    return {"blob": b64(cp.pack_large(cid, name, version, unb64(bit), unb64(app), fpga=fpga, desc=unb64(desc), pre=unb64(pre), post=unb64(post)))}


def op_txu_pack(cp, blob, host, app, version, commit):
    return {"blob": b64(txu_pack().pack(unb64(host), unb64(app), version, commit))}


OPS = {"facts": op_facts, "cor_check": op_cor_check, "txu_read": op_txu_read, "pack_large": op_pack_large, "txu_pack": op_txu_pack}


def main():
    out = os.fdopen(os.dup(1), "w", encoding="utf-8")
    os.dup2(2, 1)                   # what the SDK prints goes to stderr; stdout carries the result alone
    try:
        harden()
        head, _, blob = sys.stdin.buffer.read().partition(b"\n")
        req = json.loads(head)
        op = OPS[req["op"]]
        sys.path.insert(0, os.path.join(req["root"], "tools"))
        import cor_pack
    except Exception as e:
        res = {"sdk_error": "%s: %s" % (type(e).__name__, e)}
    else:
        try:
            res = {"result": op(cor_pack, blob, **req.get("args", {}))}
        except Exception as e:
            traceback.print_exc()
            res = {"error": [type(e).__name__, str(e)]}
    out.write(json.dumps(res, default=repr))
    out.flush()


if __name__ == "__main__":
    main()
