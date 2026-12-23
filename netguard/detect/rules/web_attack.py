"""Web attacks: SQL injection, XSS, path traversal (L7, SHOULD).

Networking idea: plain HTTP (port 80) travels as readable text, e.g.
    GET /?id=1%27+OR+1%3D1-- HTTP/1.1
Signature detection (proposal 2.4) looks for known fingerprints in that text. Browsers and
curl URL-encode special characters (' becomes %27, space becomes + or %20), so the text is
decoded first; attackers also double-encode, so we decode twice. Patterns follow the OWASP
Top 10 injection category. HTTPS is encrypted and therefore out of scope (proposal 3.2).
"""

from __future__ import annotations

import html
import re
from urllib.parse import unquote_plus

from ...models import Alert, PacketSummary
from .base import Rule

SIGNATURES: list[tuple[str, re.Pattern[str]]] = [
    # ' OR 1=1 / " or "a"="a  : always-true condition
    ("SQL Injection", re.compile(r"""['"]\s*(or|\|\|)\b\s*['"]?\w+['"]?\s*=\s*['"]?\w+""")),
    ("SQL Injection", re.compile(r"union(\s|/\*.*?\*/|\+)+(all\s+)?select")),
    ("SQL Injection", re.compile(r"""['";]\s*(drop|delete|insert|update)\s+(table|from|into|\w+\s+set)""")),
    ("SQL Injection", re.compile(r"""['"]\s*(--|#|/\*)(?=[\s&;)]|$)""")),  # quote followed by a comment
    ("SQL Injection", re.compile(r"\b(sleep|benchmark|pg_sleep)\s*\(\s*\d|information_schema|xp_cmdshell")),
    ("XSS", re.compile(r"<\s*script\b|javascript\s*:|<\s*(img|svg|iframe|body)\b[^>]*\bon\w+\s*=")),
    ("XSS", re.compile(r"\bon(error|load|mouseover|focus)\s*=\s*['\"]?\s*(alert|prompt|confirm|eval)")),
    ("Path Traversal", re.compile(r"(\.\./|\.\.\\){2,}|/etc/passwd|/etc/shadow|boot\.ini")),
]

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"PATCH ", b"OPTIONS ")


def normalise(raw: bytes) -> str:
    text = raw.decode("latin-1")
    for _ in range(4):  # decode until stable (double/triple encoding such as %252527)
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    text = html.unescape(text).lower()
    return re.sub(r"/\*.*?\*/", " ", text)  # inline SQL comment used as a space: '/**/or/**/1=1


def match(raw: bytes) -> tuple[str, str] | None:
    """Return (attack name, matched text) for the first signature found, else None."""
    text = normalise(raw)
    for name, pattern in SIGNATURES:
        m = pattern.search(text)
        if m:
            return name, m.group(0)
    return None


class WebAttackRule(Rule):
    rule_id = "web_attack"
    attack = "Web Attack"
    layer = "Application (L7)"
    priority = "SHOULD"

    def __init__(self, cfg) -> None:
        super().__init__(cfg)
        self.ports = set(cfg.get("ports", [80, 8080]))

    def process(self, p: PacketSummary) -> list[Alert]:
        if p.proto != "TCP" or p.dport not in self.ports or not p.payload:
            return []
        if not p.payload.startswith(HTTP_METHODS) and b"=" not in p.payload:
            return []  # neither a request line nor a form body
        found = match(p.payload)
        if not found:
            return []
        name, snippet = found
        request_line = p.payload.split(b"\r\n", 1)[0].decode("latin-1")[:120]
        return [self.alert(p, f"matched {snippet!r} in: {request_line}", attack=name)]
