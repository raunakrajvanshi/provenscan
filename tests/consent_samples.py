"""Sample permission requests for tests."""

from datetime import UTC, datetime, timedelta
from typing import Any

START = datetime(2031, 3, 3, 9, tzinfo=UTC)
OWNER, LEAD, OTHER_LEAD = "Olive Owner", "Sam Security", "Lee Lead"


def request(number: int = 1, /, **changes: Any) -> dict[str, Any]:  # noqa: ANN401
    data: dict[str, Any] = {
        "project": "Clinic booking app",
        "owner": OWNER,
        "option": "product_docs",
        "client_owned": False,
        "targets": [
            {
                "scheme": "http",
                "host": "app",
                "port": 8080,
                "path_prefix": "/",
                "environment": "test",
            }
        ],
        "areas": ["rbac", "sqli", "jwt"],
        "off_limits": ["/health"],
        "emergency_contact": "+1 555 0100",
        "starts_at": START,
        "ends_at": START + timedelta(days=7),
    }
    if number == 2:
        data["option"] = "product_docs_code"
        data["code_scope"] = {
            "repository": "git@example.test:clinic/app.git",
            "commit": "a" * 40,
            "folders": ["src"],
        }
    return data | changes
