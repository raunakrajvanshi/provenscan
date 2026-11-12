"""Command line: python -m practice_app.model_check --provider api"""

import argparse
import sys
from pathlib import Path

from practice_app.model_check.check import recommend, report, run
from practice_app.model_check.providers import PROVIDERS, ProviderError

parser = argparse.ArgumentParser(description="Check that the model will do this kind of testing")
parser.add_argument("--provider", choices=sorted(PROVIDERS), default="api")
parser.add_argument("--model", default="claude-opus-5-6")
parser.add_argument("--repeats", type=int, default=5, help="attempts per task")
parser.add_argument("--output", type=Path, default=Path("reports/model-check.md"))
args = parser.parse_args()
try:
    attempts = run(PROVIDERS[args.provider], args.model, args.repeats)
except ProviderError as error:
    sys.exit(f"The check didn't run, so there is no recommendation. Cause: {error}")
args.output.parent.mkdir(parents=True, exist_ok=True)
args.output.write_text(report(attempts, args.model, args.provider))
print(f"{recommend(attempts)}: see {args.output}")
