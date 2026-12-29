"""The `provenscan evaluation` commands.

The gateway's container has this file but not the practice app, so the real work is imported late.
"""

import argparse
import os
from pathlib import Path
from typing import Any


def _path(name: str, default: str) -> Path:
    return Path(os.environ.get(name, default))


def add(modules: Any) -> None:  # noqa: ANN401
    evaluation = modules.add_parser("evaluation", help="test the tester on apps with known answers")
    evaluation.add_argument(
        "--store", type=Path, default=_path("PROVENSCAN_EVALUATION", "evaluation_store"),
        help="where results and the sealed holdout set are kept (default: %(default)s)",
    )  # fmt: skip
    evaluation.add_argument(
        "--holdout-key", type=Path, default=_path("PROVENSCAN_HOLDOUT_KEY", "data/holdout.key"),
        help="the file that opens the holdout set (default: %(default)s)",
    )  # fmt: skip
    actions = evaluation.add_subparsers(dest="action", required=True)
    actions.add_parser("sets", help="list the sets, and how often the holdout set was used")

    def exam(name: str, text: str, *, one: bool = True) -> Any:  # noqa: ANN401
        command = actions.add_parser(name, help=text)
        if one:
            command.add_argument("--runner", required=True, help="the tester's name")
        command.add_argument("--repeats", type=int, default=3, help="at least 3 (default)")
        command.add_argument(
            "--minutes", type=float, default=60, help="limit for one run, at most 60"
        )
        command.add_argument("--yes", action="store_true", help="agree to the token use now")
        return command

    running = exam("run", "try a tester and show every detail")
    running.add_argument("--set", choices=("development", "validation"), default="development")
    running.add_argument("--report", type=Path, help="also write the result to this file")
    deciding = exam("gate", "decide on a release with the holdout set, and show totals only")
    deciding.add_argument("--by", required=True, help="your full name")
    releasing = exam("release", "try a learning bundle, and release it only if it is better")
    releasing.add_argument("--bundle", type=int, required=True, help="its number")
    releasing.add_argument("--by", required=True, help="your full name, as a security lead")
    releasing.add_argument("--report", type=Path, help="also write the result to this file")
    comparing = exam("frameworks", "compare the three AI frameworks, and choose one", one=False)
    comparing.add_argument("--report", type=Path, help="also write the details to this file")
    comparing.add_argument("--decision", type=Path, help="also write the decision to this file")
    creating = actions.add_parser("create-holdout", help="pick new secret apps")
    creating.add_argument("--by", required=True, help="your full name")
    creating.add_argument("--replace", action="store_true", help="forget the old set for good")


def run(args: argparse.Namespace) -> int:
    from provenscan.evaluation import commands

    return commands.run(args)
