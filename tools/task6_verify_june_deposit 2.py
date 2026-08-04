"""DONE-WHEN item 7: verify the June deposit is byte-untouched. READ-ONLY."""
import argparse, hashlib, json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from trace_runtime.paths import deposit_dir, v2_protocol_dir  # noqa: E402

_ap = argparse.ArgumentParser(description=__doc__)
_ap.add_argument("--out", default=None, help="where to write deposit_verification.json")
_args = _ap.parse_args()

D = deposit_dir()
m = json.loads((D / "DEPOSIT_BUNDLE_MANIFEST.json").read_text())
entries = m["entries"]

ok = mismatch = missing = 0
bad = []
for i, e in enumerate(entries):
    p = D / e["path"]
    try:
        if not p.exists():
            missing += 1; bad.append(("MISSING", e["path"], e["sha256"], None)); continue
        h = hashlib.sha256()
        with open(p, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        got = h.hexdigest()
        if got == e["sha256"]:
            ok += 1
        else:
            mismatch += 1; bad.append(("MISMATCH", e["path"], e["sha256"], got))
    except OSError as exc:
        missing += 1; bad.append(("UNREADABLE", e["path"], e["sha256"], str(exc)))
    if (i + 1) % 4000 == 0:
        print(f"  ... {i+1}/{len(entries)}", flush=True)

print(f"\nentries in manifest : {len(entries)}")
print(f"hash MATCH          : {ok}")
print(f"hash MISMATCH       : {mismatch}")
print(f"missing/unreadable  : {missing}")
print(f"\nVERDICT: {'BYTE-UNTOUCHED' if mismatch == 0 and missing == 0 else 'DEPOSIT ALTERED OR INCOMPLETE'}")
if bad:
    print(f"\nfirst {min(10,len(bad))} problems:")
    for kind, path, want, got in bad[:10]:
        print(f"  {kind:<11} {path}")
        print(f"              manifest={want}  actual={got}")
json.dump({"entry_count": len(entries), "match": ok, "mismatch": mismatch,
           "missing_or_unreadable": missing,
           "verdict": "BYTE-UNTOUCHED" if mismatch == 0 and missing == 0 else "ALTERED",
           "problems": [{"kind": k, "path": p, "manifest_sha256": w, "actual": g} for k, p, w, g in bad[:50]]},
          open(_args.out or (v2_protocol_dir() / "deposit_verification.json"), "w"), indent=2)
