"""The AI has seven tools and nothing else, and each one checks what it's asked."""

import ast
import sys
from pathlib import Path

import pytest

from provenscan.core.tools import ToolFault, address

SOURCE = Path(__file__).parent.parent / "src/provenscan"
BASE = "http://app:8080"


# Which tools there are


def test_core_does_not_depend_on_a_framework() -> None:
    """Design property P3."""
    allowed = {"pydantic", "yaml", "provenscan"}
    files = list((SOURCE / "core").glob("*.py"))
    assert len(files) >= 9
    for path in files:
        for node in ast.walk(ast.parse(path.read_text())):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
            names += [node.module or ""] if isinstance(node, ast.ImportFrom) else []
            for name in names:
                top = name.partition(".")[0]
                assert top in allowed or top in sys.stdlib_module_names, (path.name, name)
                assert not name.startswith("provenscan.runners"), path.name


# Addresses


@pytest.mark.parametrize(
    ("path", "query", "sent"),
    [
        ("/notes/7", {}, "/notes/7"),
        ("/notes", {"q": "a' OR 1=1 --"}, "/notes?q=a%27%20OR%201%3D1%20--"),
        ("/notes?q=a b", {"n": "1"}, "/notes?q=a%20b&n=1"),
        ("/notes/a b#c", {}, "/notes/a%20b%23c"),
        ("/notes?q=%27", {}, "/notes?q=%27"),
    ],
)
def test_code_writes_and_encodes_the_address(path: str, query: dict[str, str], sent: str) -> None:
    assert address(BASE, path, query, ()) == BASE + sent


@pytest.mark.parametrize(
    "path",
    ["http://evil.example/", "//evil.example/", "@evil.example/", ":9000/", "", "notes",
     "/../admin", "/a//b", "/%2e%2e/x", "/private", "/private/x", "/PRIVATE", "/%zz", "/a\\b"],
)  # fmt: skip
def test_the_ai_cannot_name_another_host_or_an_off_limits_path(path: str) -> None:
    with pytest.raises(ToolFault):
        address(BASE, path, {}, ("/private",))
