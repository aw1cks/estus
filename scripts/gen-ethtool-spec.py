#!/usr/bin/env python3
"""Generate src/native_payload/libraries/estus_ethtool_spec.py.

The module is a pruned, machine-readable copy of the Linux ethtool netlink spec
(src/native_payload/libraries/vendor/ethtool.yaml, kernel tag v6.18) for the
vendored YNL library. It keeps the operations the estus_ethtool library
supports and the attribute sets, enums and structs they reference.

    uvx --with pyyaml python scripts/gen-ethtool-spec.py           # rewrite
    uvx --with pyyaml python scripts/gen-ethtool-spec.py --check   # CI: fail if stale

Run it again after changing OPS, SPEC_PATCHES or the vendored YAML.
"""

import argparse
import copy
import importlib.util
import json
import pathlib
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
LIBRARIES = ROOT / "src/native_payload/libraries"
SOURCE = LIBRARIES / "vendor/ethtool.yaml"
OUTPUT = LIBRARIES / "estus_ethtool_spec.py"
SPDX = "((GPL-2.0 WITH Linux-syscall-note) OR BSD-3-Clause)"

# Operations kept in the generated spec. Notifications, dumps and the
# operations nothing consumes are dropped; the library issues do-requests only.
OPS = [
    "strset-get",
    "linkinfo-get", "linkinfo-set",
    "linkmodes-get", "linkmodes-set",
    "linkstate-get",
    "debug-get", "debug-set",
    "wol-get", "wol-set",
    "features-get", "features-set",
    "privflags-get", "privflags-set",
    "rings-get", "rings-set",
    "channels-get", "channels-set",
    "coalesce-get", "coalesce-set",
    "pause-get", "pause-set",
    "eee-get", "eee-set",
    "fec-get", "fec-set",
    "module-eeprom-get",
    "stats-get",
    "module-get", "module-set",
    "rss-get", "rss-set",
]

# Corrections for attributes the YNL decoder cannot read as the spec describes
# them. The kernel nests every statistic as ETHTOOL_A_STATS_GRP_STAT { <id>:
# u64 }, so the attribute is a nest, not a scalar, and the groups, statistics
# and histogram buckets repeat inside one reply while the spec omits multi-attr.
# {attribute set: {attribute: {key: value}}}; estus_ethtool.py unpacks "stat".
SPEC_PATCHES = {
    "stats": {"grp": {"multi-attr": True}},
    "stats-grp": {
        "stat": {"type": "binary", "multi-attr": True},
        "hist-rx": {"multi-attr": True},
        "hist-tx": {"multi-attr": True},
    },
}

ATTR_KEYS = (
    "name", "type", "value", "nested-attributes", "multi-attr", "sub-type", "enum",
    "enum-as-flags", "byte-order", "struct", "len", "display-hint", "type-value",
    "selector", "sub-message",
)
SET_KEYS = ("name", "subset-of")


def load_nlspec():
    path = LIBRARIES / "estus_nlspec.py"
    spec = importlib.util.spec_from_file_location("estus_nlspec", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def prune_attribute_set(attr_set):
    pruned = {key: attr_set[key] for key in SET_KEYS if key in attr_set}
    patches = SPEC_PATCHES.get(attr_set["name"], {})
    attributes = []
    for attr in attr_set["attributes"]:
        kept = {key: attr[key] for key in ATTR_KEYS if key in attr}
        kept.update(patches.get(attr["name"], {}))
        attributes.append(kept)
    pruned["attributes"] = attributes
    return pruned


def prune_definition(definition):
    pruned = {
        key: definition[key] for key in ("name", "type", "value-start") if key in definition
    }
    if "entries" in definition:
        entries = []
        for entry in definition["entries"]:
            if isinstance(entry, dict):
                entry = {key: entry[key] for key in ("name", "value") if key in entry}
                if list(entry) == ["name"]:
                    entry = entry["name"]
            entries.append(entry)
        pruned["entries"] = entries
    if "members" in definition:
        pruned["members"] = [
            {key: member[key] for key in ATTR_KEYS + ("enum",) if key in member}
            for member in definition["members"]
        ]
    return pruned


def build():
    """Return the pruned spec dictionary."""
    nlspec = load_nlspec()
    full = yaml.safe_load(SOURCE.read_text(encoding="utf-8"))
    # The operation numbers are implicit and directional, so dropping an
    # operation shifts the ones after it: resolve them on the full spec first.
    family = nlspec.SpecFamily(copy.deepcopy(full))
    listed = {op["name"]: op for op in full["operations"]["list"]}

    operations = []
    for name in OPS:
        op = family.msgs[name]
        elem = listed[name]
        mode_name = "do" if "do" in elem else "dump"
        mode = {"request": {"value": op.req_value}}
        if "reply" in elem[mode_name]:
            if op.rsp_value is None:
                raise SystemExit(f"{name}: reply without a resolved value")
            mode["reply"] = {"value": op.rsp_value}
        operations.append({"name": name, "attribute-set": elem["attribute-set"], mode_name: mode})

    attr_sets = {attr_set["name"]: attr_set for attr_set in full["attribute-sets"]}


    needed_sets = set()
    needed_defs = set()

    def need_set(name):
        if name in needed_sets:
            return
        needed_sets.add(name)
        attr_set = attr_sets[name]
        if "subset-of" in attr_set:
            need_set(attr_set["subset-of"])
        for attr in attr_set["attributes"]:
            if "nested-attributes" in attr:
                need_set(attr["nested-attributes"])
            if "enum" in attr:
                needed_defs.add(attr["enum"])
            if "struct" in attr:
                needed_defs.add(attr["struct"])

    for op in operations:
        need_set(op["attribute-set"])

    # Document order is the numbering order for subsets, so keep it.
    spec = {
        "name": full["name"],
        "protocol": full["protocol"],
        "definitions": [
            prune_definition(d) for d in full["definitions"] if d["name"] in needed_defs
        ],
        "attribute-sets": [
            prune_attribute_set(s) for s in full["attribute-sets"] if s["name"] in needed_sets
        ],
        "operations": {"enum-model": "directional", "list": operations},
    }
    missing = needed_defs - {d["name"] for d in spec["definitions"]}
    if missing:
        raise SystemExit(f"definitions missing from the spec: {sorted(missing)}")

    # The pruned spec must resolve and keep the full spec's numbering.
    pruned = nlspec.SpecFamily(copy.deepcopy(spec))
    for name in OPS:
        a, b = family.msgs[name], pruned.msgs[name]
        if (a.req_value, a.rsp_value) != (b.req_value, b.rsp_value):
            raise SystemExit(f"{name}: operation numbering changed by pruning")
    for attr_set in spec["attribute-sets"]:
        original = family.attr_sets[attr_set["name"]]
        for name, attr in pruned.attr_sets[attr_set["name"]].items():
            if original[name].value != attr.value:
                raise SystemExit(f"{attr_set['name']}.{name}: attribute value changed by pruning")
    return spec


def compact(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=False)


def render(spec):
    """One line per definition, attribute set and operation keeps diffs readable."""
    head = {key: spec[key] for key in ("name", "protocol")}
    lines = [compact(head)[:-1]]
    lines.append(',"definitions":[\n' + ",\n".join(compact(d) for d in spec["definitions"]) + "\n]")
    lines.append(',"attribute-sets":[\n' + ",\n".join(compact(s) for s in spec["attribute-sets"]) + "\n]")
    operations = spec["operations"]
    lines.append(
        ',"operations":{"enum-model":' + compact(operations["enum-model"]) + ',"list":[\n'
        + ",\n".join(compact(op) for op in operations["list"]) + "\n]}}"
    )
    body = "\n".join(lines)
    if "'''" in body or body.endswith("'"):
        raise SystemExit("spec text cannot be embedded in a raw triple-quoted string")
    json.loads(body)
    return (
        "# Code generated by scripts/gen-ethtool-spec.py from\n"
        "# vendor/ethtool.yaml (Linux v6.18 Documentation/netlink/specs/ethtool.yaml).\n"
        "# DO NOT EDIT: run `uvx --with pyyaml python scripts/gen-ethtool-spec.py`.\n"
        f"# SPDX-License-Identifier: {SPDX}\n"
        "\n"
        "import json\n"
        "\n"
        "SPEC = json.loads(r'''" + body + "''')\n"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if the generated file is stale")
    args = parser.parse_args()
    text = render(build())
    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.exists() else ""
        if current != text:
            print(
                f"{OUTPUT.relative_to(ROOT)} is stale; run: "
                "uvx --with pyyaml python scripts/gen-ethtool-spec.py",
                file=sys.stderr,
            )
            return 1
        return 0
    OUTPUT.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
