"""Take secrets out of text before the tester or the log sees it."""

import json
import re
from collections.abc import Iterable
from urllib.parse import quote, quote_plus

GONE = "[removed]"
_SECRET_NAMES = r"pass(?:word|wd|code)?|pwd|secret|token|api[_-]?key|authorization|cookie|session"
SECRET_NAME = re.compile(_SECRET_NAMES, re.IGNORECASE)
# A product decides how long its replies are, and one that takes minutes to clean would stop the
# gateway. So the patterns for secrets never start again in the middle of a word and never give
# back what they have read (`++` and `*+`). Otherwise the time grows with the square of the length.
_TOKENS = re.compile(r"eyJ[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]*){0,4}")
_BEARER = re.compile(r"\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE)
_JSON_FIELD = re.compile(
    rf'("(?=[^"]*?(?:{_SECRET_NAMES}))[^"]*+"\s*:\s*)"(?:[^"\\]|\\.)*"', re.IGNORECASE
)
_FORM_FIELD = re.compile(
    rf"(?<![\w-])((?=[\w-]*?(?:{_SECRET_NAMES}))[\w-]++=)[^&\s\"']+", re.IGNORECASE
)
# These do start again at each letter. That's why `everything` uses them on a limited text only.
_PERSONAL = re.compile(
    r"[\w.+-]+(?:@|%40)[\w-]+(?:\.[\w-]+)+"  # email addresses
    r"|(?<![\w-])\+?\d[\d ().-]{7,}\d(?![\w-])"  # phone, card and identity numbers
    r"|\b\d{4}-\d{2}-\d{2}\b"  # dates of birth
)


def _forms(secret: str) -> set[str]:
    return {secret, quote(secret, safe=""), quote_plus(secret), json.dumps(secret)[1:-1]}


class Redactor:
    def __init__(self, secrets: Iterable[str] = ()) -> None:
        self._known: set[str] = set()
        for secret in secrets:
            self.learn(secret)

    def learn(self, secret: str) -> None:
        """Remember an exact secret, such as a session token, so that it's always removed."""
        if secret:
            # A new set each time, because other requests may be reading the old one.
            self._known = self._known | _forms(secret)

    def secrets(self, text: str) -> str:
        """For the tester: no passwords or tokens. The rest of the target's reply is kept."""
        for known in sorted(self._known, key=len, reverse=True):
            text = text.replace(known, GONE)
        text = _TOKENS.sub(GONE, text)
        text = _BEARER.sub(rf"\1 {GONE}", text)
        return _FORM_FIELD.sub(rf"\1{GONE}", _JSON_FIELD.sub(rf'\1"{GONE}"', text))

    def everything(self, text: str, longest: int = 300) -> str:
        """For the log: no passwords, tokens or personal data."""
        text = self.secrets(text)
        part = _PERSONAL.sub(GONE, text[: 10 * longest])
        whole = len(text) <= 10 * longest and len(part) <= longest
        return part if whole else part[:longest] + "..."
