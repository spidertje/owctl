#!/usr/bin/env python3
"""analyst_precision.py — Phase 3 measurement surface (read-only).

Prints the verdict-measured precision of the AI analyst (fleet-wide and per
dedup_key) plus currently suppressed keys. With --golden OUT additionally
dumps the digest corpus + findings to a JSON file: the golden set for
offline replay when tuning prompts or swapping models (docs/AI-ANALYSER.md
'§9 Phase 3: ships against golden set + measured precision').

Usage: OWCTL_DATA=/path/to/data [python scripts/analyst_precision.py] [--golden out.json]
"""
import json
import os
import sys
from pathlib import Path

os.environ.setdefault("OWCTL_ALLOW_OPEN", "1")  # import-time gate only; no server here
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import owctl  # noqa: E402


def main() -> int:
    golden = None
    if "--golden" in sys.argv:
        golden = sys.argv[sys.argv.index("--golden") + 1]
    prec = owctl.analyst_precision()
    v = prec["useful"] + prec["noise"]
    print(f"verdicts: {v} (useful={prec['useful']} noise={prec['noise']})")
    print(f"precision: {prec['precision'] if prec['precision'] is not None else 'no verdicts yet'}")
    for k in sorted(prec["keys"], key=lambda x: -(x["useful"] + x["noise"])):
        flag = " [SUPPRESSED]" if k["dedup_key"] in prec["suppressed"] else ""
        print(f"  {k['dedup_key'][:60]:60s} u={k['useful']} n={k['noise']}{flag}")
    stories = owctl.q("SELECT ts, model, signals_in, findings_in FROM ai_stories ORDER BY ts DESC LIMIT 5")
    print(f"stories: {len(stories)} recent" + (f" (latest {stories[0]['ts']})" if stories else ""))
    if golden:
        corpus = {
            "generated_at": owctl.now(),
            "digest": [dict(r) for r in owctl.q(
                "SELECT id, ts, source, device_name, kind, sig, message, count FROM ai_digest")],
            "findings": [dict(r) for r in owctl.q(
                "SELECT ts, device_name, severity, title, body, evidence, confidence, model, dedup_key, verdict FROM ai_findings")],
            "precision": prec,
        }
        with open(golden, "w", encoding="utf-8") as fh:
            json.dump(corpus, fh, indent=1)
        print(f"golden set written: {golden} ({len(corpus['digest'])} digest rows, "
              f"{len(corpus['findings'])} findings)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
