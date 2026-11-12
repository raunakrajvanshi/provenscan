"""Command line: python -m practice_app.builder vulnerable-0 repaired-0 variant-41"""

import argparse
from typing import cast, get_args

from practice_app.app.flaws import Profile
from practice_app.builder.variants import BASE_IMAGE, build, docker_build


def variant(text: str) -> tuple[Profile, int]:
    profile, _, seed = text.partition("-")
    if profile not in get_args(Profile) or not seed.isdigit():
        raise argparse.ArgumentTypeError("use vulnerable-N, repaired-N or variant-N")
    return cast(Profile, profile), int(seed)


parser = argparse.ArgumentParser(description="Build practice apps and their answer keys")
parser.add_argument("variants", nargs="*", type=variant, metavar="PROFILE-SEED")
parser.add_argument("--files-only", action="store_true", help="skip the Docker images")
parser.add_argument("--runner", action="store_true", help="build the proof and test image too")
args = parser.parse_args()

if args.runner:
    docker_build("runner", "practice-app:runner")
if args.variants and not args.files_only:
    docker_build("app", BASE_IMAGE)
for profile, seed in args.variants:
    result = build(seed, profile, image=not args.files_only)
    print(f"{result.name}: answer key {result.answer_key}, tester pack {result.tester_pack}")
