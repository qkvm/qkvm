"""Microsoft 365 on loopback, as far as a mail alert meets it: Entra's token endpoint and Graph's sendMail, of every cloud.

It behaves as Microsoft's pages say they do (read 2026-12-22; the links are in GUIDE.md): a client's own credentials bring
a token for one cloud's Graph, with the rights the application has at that moment; sendMail takes a mail for one mailbox
and answers 202 with nothing in it; and what is wrong is answered with their status, `error` word or `code`, and words.
Every request is kept as it came. `answers[host]`, where a test sets it, is answered instead (FakeService).
"""

from __future__ import annotations

import itertools
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote

import pytest

from tests.fake_alerts import Answer, Arrived, FakeService

LOGIN, GRAPH = "login.microsoftonline.com", "graph.microsoft.com"
US_LOGIN = "login.microsoftonline.us"
CHINA_LOGIN, CHINA_GRAPH = "login.partner.microsoftonline.cn", "microsoftgraph.chinacloudapi.cn"
GCC_HIGH_GRAPH, DOD_GRAPH = "graph.microsoft.us", "dod-graph.microsoft.us"
HOSTS = (LOGIN, GRAPH, US_LOGIN, GCC_HIGH_GRAPH, DOD_GRAPH, CHINA_LOGIN, CHINA_GRAPH)
GRAPHS = {LOGIN: (GRAPH,), US_LOGIN: (GCC_HIGH_GRAPH, DOD_GRAPH), CHINA_LOGIN: (CHINA_GRAPH,)}

TENANT = "aaaabbbb-0000-cccc-1111-dddd2222eeee"
CLIENT = "00001111-aaaa-2222-bbbb-3333cccc4444"
SECRET = "A1b8Q~dE3fH4iJ5kL6mN7oP8qR9sT0uV1wX2yZ3a"
MAILBOX = "alerts@example.com"


def _said(status: int, body: dict[str, Any], **headers: str) -> Answer:
    return Answer(status, json.dumps(body).encode(), {"Content-Type": "application/json; charset=utf-8", **headers})


def refused_token(status: int, error: str, number: int, words: str) -> Answer:
    """What Entra says where it gives no token: OAuth's word, and its own number and words with the lines that follow them."""
    said = f"AADSTS{number}: {words} Trace ID: 0000aaaa-11bb-cccc-dd22-eeeeee333333 Correlation ID: aaaa0000-bb11-2222-33cc-444444dddddd Timestamp: 2026-12-22 02:02:12Z"
    return _said(status, {"error": error, "error_description": said, "error_codes": [number], "trace_id": "0000aaaa-11bb-cccc-dd22-eeeeee333333"})


def refused_mail(status: int, code: str, words: str, **headers: str) -> Answer:
    """What Graph says where it takes no mail."""
    return _said(status, {"error": {"code": code, "message": words, "innerError": {"request-id": "94fb3b52-452a-4535-a601-69e0a90e3aa2"}}}, **headers)


class FakeM365(FakeService):
    def __init__(self, folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.tenants = {TENANT, "example.onmicrosoft.com"}
        self.secrets = {CLIENT: SECRET}  # each application's secret; one that ran out is in `expired`
        self.expired: set[str] = set()
        self.may_send = {MAILBOX}  # the mailboxes the application may send from (Mail.Send, by its scope in Exchange)
        self.mailboxes = {MAILBOX, "boss@example.com"}
        self.lasts: Any = 3599  # expires_in
        self.tokens: dict[str, tuple[str, frozenset[str]]] = {}  # a token given -> (the Graph it is for, what its bearer might do then)
        self.mails: list[dict[str, Any]] = []  # what was taken: the mailbox, and the message
        self._numbers = itertools.count(1)
        super().__init__(folder, monkeypatch, HOSTS)

    def answer_to(self, arrived: Arrived) -> Answer:
        if self.answers.get(arrived.host):
            return super().answer_to(arrived)
        return self._token(arrived) if arrived.host in GRAPHS else self._mail(arrived)

    def _token(self, arrived: Arrived) -> Answer:
        path = re.fullmatch(r"/([^/]+)/oauth2/v2\.0/token", arrived.path)
        form = {name: values[0] for name, values in parse_qs(arrived.body.decode("ascii"), keep_blank_values=True).items()}
        if path is None or arrived.headers.get("Content-Type") != "application/x-www-form-urlencoded" or form.get("grant_type") != "client_credentials":
            return refused_token(400, "invalid_request", 900144, "The request body must contain the following parameter: 'grant_type'.")
        if path[1] not in self.tenants:
            return refused_token(400, "invalid_request", 90002, f"Tenant '{path[1]}' not found. Check to make sure you have the correct tenant ID.")
        graph = next((one for one in GRAPHS[arrived.host] if form.get("scope") == f"https://{one}/.default"), None)
        if graph is None:
            return refused_token(400, "invalid_scope", 70011, "The provided value for the input parameter 'scope' is not valid.")
        client = form.get("client_id", "")
        if client not in self.secrets:
            return refused_token(400, "unauthorized_client", 700016, f"Application with identifier '{client}' was not found in the directory 'Example'.")
        if form.get("client_secret") in self.expired:
            return refused_token(401, "invalid_client", 7000222, f"The provided client secret keys for app '{client}' are expired. Visit the Azure portal to create new keys for your app.")
        if form.get("client_secret") != self.secrets[client]:
            return refused_token(401, "invalid_client", 7000215, f"Invalid client secret provided. Ensure the secret being sent in the request is the client secret value, not the client secret ID, for a secret added to app '{client}'.")
        token = f"eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.T0kEn{next(self._numbers):04d}zQ7xW9vB2nM4kJ6hG8fD1sA3pO5iU.s1gN4tUr3"
        self.tokens[token] = (graph, frozenset(self.may_send))
        return _said(200, {"token_type": "Bearer", "expires_in": self.lasts, "ext_expires_in": self.lasts, "access_token": token})

    def _mail(self, arrived: Arrived) -> Answer:
        kind, _, token = arrived.headers.get("Authorization", "").partition(" ")
        graph, may = self.tokens.get(token, ("", frozenset())) if kind == "Bearer" else ("", frozenset())
        if graph != arrived.host:
            return refused_mail(401, "InvalidAuthenticationToken", "Access token is empty or not valid.")
        path = re.fullmatch(r"/v1\.0/users/([^/?]+)/sendMail", arrived.path)
        if path is None or arrived.headers.get("Content-Type") != "application/json":
            return refused_mail(400, "BadRequest", "Resource not found for the segment.")
        mailbox = unquote(path[1])
        if mailbox not in may:
            return refused_mail(403, "ErrorAccessDenied", "Access is denied. Check credentials and try again.")
        if mailbox not in self.mailboxes:
            return refused_mail(404, "ErrorInvalidUser", f"The requested user '{mailbox}' is invalid.")
        self.mails.append({"mailbox": mailbox, **json.loads(arrived.body)})
        return Answer(202, b"")
