"""Test accounts. The tester uses an alias, and only the gateway knows the password."""

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, SecretStr


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Account(_Strict):
    username: str
    password: SecretStr


class SignIn(_Strict):
    """How to sign in: send JSON to `url`, then read the token from `token_field`."""

    url: str
    username_field: str = "username"
    password_field: str = "password"
    token_field: str = "access_token"


class Accounts(_Strict):
    sign_in: SignIn
    accounts: dict[str, Account] = Field(min_length=1)
    key_host: str = ""
    """Our own server on the test network, such as http://keyhost:8081, where JWT-05 puts its test
    key. The gateway writes to it, and the product may read from it."""


def load_accounts(path: Path) -> Accounts:
    return Accounts.model_validate(yaml.safe_load(path.read_text()))
