"""Get the search for secrets. It goes into the project's data folder, not into the system."""

import hashlib
import io
import os
import platform
import tarfile
from collections.abc import Callable
from pathlib import Path

import httpx

from provenscan.code_inspection.secrets import GITLEAKS_VERSION, Gitleaks
from provenscan.code_inspection.snapshot import InspectionError

# From the publisher's own list of checksums for this version.
_CHECKSUMS = {
    "darwin_arm64": "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
    "darwin_x64": "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
    "linux_arm64": "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
    "linux_x64": "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
}
_PLACE = "https://github.com/gitleaks/gitleaks/releases/download"


def this_computer() -> str:
    kind = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x64", "amd64": "x64"}
    machine = platform.machine().lower()
    return f"{platform.system().lower()}_{kind.get(machine, machine)}"


def download(url: str) -> bytes:
    try:
        return httpx.get(url, follow_redirects=True, timeout=120).raise_for_status().content
    except httpx.HTTPError as error:
        raise InspectionError(f"the download failed: {type(error).__name__}") from None


def install(program: Path, get: Callable[[str], bytes] = download) -> None:
    """Fetch one exact version, and refuse anything that isn't byte for byte what we expect."""
    name = this_computer()
    if name not in _CHECKSUMS:
        raise InspectionError(f"there is no search for secrets for this kind of computer: {name}")
    packed = get(f"{_PLACE}/v{GITLEAKS_VERSION}/gitleaks_{GITLEAKS_VERSION}_{name}.tar.gz")
    if hashlib.sha256(packed).hexdigest() != _CHECKSUMS[name]:
        raise InspectionError("the download isn't the file that we expect, so it wasn't used")
    with tarfile.open(fileobj=io.BytesIO(packed), mode="r:gz") as archive:
        found = "gitleaks" in archive.getnames()
        if not found or not (file := archive.extractfile("gitleaks")):
            raise InspectionError("the download has no program in it")
        body = file.read()
    program.parent.mkdir(parents=True, exist_ok=True)
    new = program.with_name(f"{program.name}.new")
    new.write_bytes(body)
    new.chmod(0o755)
    os.replace(new, program)
    Gitleaks(program).check()
