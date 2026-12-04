"""Held-out test of the optional Sigma layer (sigma_layer.py) on the same 117 in-scope samples as Table 8.

Three rows are measured, all scored with the same rule as heldout.py and Table 8 (scripts/_common.judge):
  sigma_only        the Sigma layer alone (CP-DFIR's own rules ignored)
  frozen_plus_sigma the frozen v1.1 CP-DFIR result (results/heldout_frozen_v1.1.json, not re-run) united per sample with
                    the Sigma layer: this is what the integrated framework reports with the frozen CP-DFIR rules
  current_plus_sigma the current CP-DFIR rules plus the Sigma layer, run end to end through normalize + correlate
                    (post-hoc: the current CP-DFIR rules were extended after the held-out run, see README)

Only alerts at level low or above count, as in Table 8. The Sigma rules are used unmodified from a fixed commit.

Usage:
  python scripts/sigma_heldout.py --sigma PATH/TO/sigma/rules/windows --source "SigmaHQ/sigma@d7c9da1"
Samples are read from real_data/heldout/ (python -c "import heldout; heldout.fetch('.')" downloads them).
Output: results/sigma_heldout.json and results/sigma_heldout_per_sample.csv
"""
import argparse
import csv
import json
import math
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import config  # noqa: E402
import correlate  # noqa: E402
import normalize  # noqa: E402
import sigma_layer  # noqa: E402
from _common import judge, load_inscope  # noqa: E402


def wilson(k, n, z=1.96):
    if not n:
        return (None, None)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(100 * (c - h)), round(100 * (c + h)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sigma", required=True, help="folder with Sigma rules (e.g. a SigmaHQ clone's rules/windows)")
    ap.add_argument("--source", default="", help="where the rules come from, e.g. SigmaHQ/sigma@d7c9da1")
    ap.add_argument("--samples", default=os.path.join(ROOT, "real_data", "heldout"))
    ap.add_argument("--out", default=os.path.join(ROOT, "results"))
    a = ap.parse_args()

    t0 = time.time()
    rules = sigma_layer.SigmaRuleSet(a.sigma, "low")
    samples, frozen = load_inscope()
    frozen_rows = {r["file"]: r for r in frozen["rows"]}
    cfg = config.load_case_config(None)
    rows = []
    for s in samples:
        p = os.path.join(a.samples, s["file"])
        if not os.path.exists(p):
            raise SystemExit(f"missing sample {p}: download the held-out set first")
        ev, st = normalize.parse_windows(p, sigma=rules)
        for k, e in enumerate(ev, 1):
            e["event_id"] = f"E{k}"
        if ev:
            correlate.correlate(ev, cfg)
        sig_hits = [h for e in ev for h in (e.get("sigma") or ())]
        sig_techs = sorted({t for h in sig_hits for t in h["techniques"]})
        cur_flags = [f for e in ev for f in e["flags"]]
        cur_techs = sorted({t for e in ev for t in e["techniques"]})
        fz = frozen_rows[s["file"]]
        fz_plus = sorted(set(fz["techniques"]) | set(sig_techs))
        row = dict(file=s["file"], label=s["label"], records=st["records_seen"], sigma_hits=len(sig_hits),
                   sigma_rules=" | ".join(sorted({h["title"] for h in sig_hits})[:3]))
        for name, alerted, techs in (("sigma_only", bool(sig_hits), sig_techs),
                                     ("frozen_plus_sigma", bool(fz["alerted"]) or bool(sig_hits), fz_plus),
                                     ("current_plus_sigma", bool(cur_flags), cur_techs)):
            ex, par = judge(s["label"], techs)
            row[f"{name}_alerted"], row[f"{name}_exact"], row[f"{name}_parent"] = int(alerted), int(ex), int(par)
            row[f"{name}_techniques"] = "|".join(techs)
        rows.append(row)

    n = len(rows)
    summary = dict(samples=n, sigma_source=a.source, sigma_rules=rules.summary(), seconds=round(time.time() - t0, 1),
                   frozen_reference=dict(alerted=frozen["in_alerted"], exact=frozen["in_exact"], parent=frozen["in_parent"]))
    for name in ("sigma_only", "frozen_plus_sigma", "current_plus_sigma"):
        d = {}
        for m in ("alerted", "parent", "exact"):
            k = sum(r[f"{name}_{m}"] for r in rows)
            d[m] = dict(count=k, pct=round(100 * k / n, 1), ci95=wilson(k, n))
        summary[name] = d
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "sigma_heldout.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=1)
    with open(os.path.join(a.out, "sigma_heldout_per_sample.csv"), "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(json.dumps({k: v for k, v in summary.items() if k != "sigma_rules"}, indent=1))


if __name__ == "__main__":
    main()
