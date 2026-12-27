"""Cut NIST ACVP test vectors down to the parameter sets Q-Vault ships.

  python tools/acvp_subset.py <folder with the downloaded files> <ACVP-Server commit>

Download each gen-val/json-files/<name>/internalProjection.json from
github.com/usnistgov/ACVP-Server as <name>.json first. Writes
internal/acvp/testdata/vectors.json (used by internal/acvp's tests).
"""

import json
import sys
from pathlib import Path

KEEP = {
    # file: (parameter set, extra group filter)
    "ML-DSA-keyGen-FIPS204": ("ML-DSA-87", {}),
    "ML-DSA-sigVer-FIPS204": ("ML-DSA-87", {"signatureInterface": "external", "preHash": "pure"}),
    "SLH-DSA-keyGen-FIPS205": ("SLH-DSA-SHA2-128s", {}),
    "SLH-DSA-sigVer-FIPS205": ("SLH-DSA-SHA2-128s", {"signatureInterface": "external", "preHash": "pure"}),
    "ML-KEM-keyGen-FIPS203": ("ML-KEM-1024", {}),
    "ML-KEM-encapDecap-FIPS203": ("ML-KEM-1024", {"function": ("encapsulation", "encapsulationKeyCheck")}),
}


def wanted(group: dict, param: str, extra: dict) -> bool:
    if group.get("parameterSet") != param:
        return False
    for k, v in extra.items():
        if (group.get(k) not in v) if isinstance(v, tuple) else group.get(k) != v:
            return False
    return True


def main() -> None:
    src, commit = Path(sys.argv[1]), sys.argv[2]
    out = {"source": "github.com/usnistgov/ACVP-Server gen-val/json-files/*/internalProjection.json",
           "commit": commit, "sets": {}}
    for name, (param, extra) in KEEP.items():
        data = json.loads((src / f"{name}.json").read_text(encoding="utf-8"))
        groups = [g for g in data["testGroups"] if wanted(g, param, extra)]
        if not groups:
            sys.exit(f"{name}: no {param} groups")
        out["sets"][name] = groups
        print(name, sum(len(g["tests"]) for g in groups), "tests")
    dst = Path(__file__).resolve().parent.parent / "internal" / "acvp" / "testdata" / "vectors.json"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(json.dumps(out, separators=(",", ":")), encoding="utf-8")
    print("wrote", dst, dst.stat().st_size // 1024, "KB")


if __name__ == "__main__":
    main()
