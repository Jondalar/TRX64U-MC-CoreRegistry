"""The index per FPGA part (T239.4.1 S2): index-t50.json and index-t100.json from the entries."""
import json
import os

import entry as entrymod
from common import PARTS

INDEX_FORMAT = 1
FIELDS = ("id", "name", "kind", "state", "maintainer", "repository", "listed")


def build(entries):
    """{part: JSON-able object}. An entry is in the index of every part it has a table for; a part nobody has lists no entry."""
    out = {}
    for part in PARTS:
        rows = []
        for e in sorted(entries, key=lambda x: x["id"]):
            if part in e:
                row = {k: e.get(k, "stable") if k == "listed" else e[k] for k in FIELDS}
                row.update({k: e[part][k] for k in entrymod.PART_KEYS})
                rows.append(row)
        out[part] = {"format": INDEX_FORMAT, "part": part, "entries": rows}
    return out


def dumps(obj):
    return json.dumps(obj, indent=1, sort_keys=True) + "\n"


def load_entries(cores_dir):
    """(entries, errors) of every cores/*.toml below `cores_dir`, validated."""
    files = {}
    for n in sorted(os.listdir(cores_dir)):
        if n.endswith(".toml"):
            with open(os.path.join(cores_dir, n), encoding="utf-8") as f:
                files["cores/" + n] = f.read()
    ents, errs = entrymod.validate_set(files)
    return [ents[k] for k in sorted(ents)], errs


def write(entries, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    paths = []
    for part, obj in build(entries).items():
        p = os.path.join(out_dir, "index-%s.json" % part)
        with open(p, "w", encoding="utf-8") as f:
            f.write(dumps(obj))
        paths.append(p)
    return paths
