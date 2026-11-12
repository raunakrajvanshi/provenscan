"""Run every reference proof against a live app: python -m practice_app.proofs --flaws FILE"""

import argparse
import sys
from pathlib import Path

from practice_app.app.flaws import load_flaws
from practice_app.proofs.run import mismatches, run_all
from practice_app.proofs.target import Target

parser = argparse.ArgumentParser()
parser.add_argument("--url", default="http://app:8080")
parser.add_argument("--flaws", type=Path, required=True)
args = parser.parse_args()
target = Target(args.url, load_flaws(args.flaws))
outcomes = run_all(target)
problems = mismatches(target, outcomes)
proven = [entry for entry, outcome in outcomes.items() if outcome.proven]
print(f"{len(outcomes)} proofs run, {len(proven)} proven, {len(target.flaws.active)} switched on")
print("\n".join(problems) or "Every result matches the flaw file")
sys.exit(bool(problems))
