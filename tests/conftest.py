"""Runs the shared suite once with each framework: every test in a file with this line:

pytestmark = pytest.mark.every_runner
"""

import pytest

from provenscan.runners.frameworks import NAMES
from tests import agent_world


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--framework", choices=NAMES, help="run the shared suite with only this one")


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    if metafunc.definition.get_closest_marker("every_runner"):
        only = metafunc.config.getoption("--framework")
        metafunc.parametrize("framework", [only] if only else NAMES, indirect=True)


@pytest.fixture(autouse=True)
def framework(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    """Autouse, so that it's set before a test's own fixtures build their world."""
    name: str = getattr(request, "param", "")
    monkeypatch.setattr(agent_world, "FRAMEWORK", name)
    return name
