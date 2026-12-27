"""Mail through Microsoft 365 (0.6.0): an alert sent from one mailbox by Microsoft Graph, by an application's own sign-in.

Microsoft is ending password sign-in for SMTP. What is left are SMTP with OAuth and Graph's sendMail; this is the second,
as the right it needs is the smaller one: to send as one mailbox (Exchange Online's role Application Mail.Send, with that
mailbox as its scope), and nothing of what is in it. GUIDE.md has an administrator's steps.

- The application signs in with its client secret (OAuth's client credentials) at the login host of its cloud, and is
  given a token of about an hour, which is kept in memory only (Sender) and never shown, logged or written down.
- Both hosts are Microsoft's own, fixed by the cloud (CLOUDS): nobody types one. Each request goes by the wall's outbound
  rules (egress.request): HTTPS alone, no redirect, bounded in time and in what is read.
- What an answer means is judged by its status and by OAuth's `error` word, as Microsoft asks; its numbers and
  descriptions are shown to whoever sets it up, and never decided by.
- A client secret ends on a day (24 months after it was made at the most). Microsoft shows that day where the secret is
  made, and to an application only with a right over every application of the tenant: so it is typed in with the secret,
  and said in time (days_left, step; server.secrets_ending).
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
import time
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from typing import Any, NamedTuple
from urllib.parse import quote, urlencode

from . import egress


class Cloud(NamedTuple):
    login: str  # where the application signs in (Microsoft Entra)
    graph: str  # what takes the mail (Microsoft Graph)


# Microsoft's clouds, each by itself (learn.microsoft.com, "National cloud deployments" of Graph and of the identity
# platform). The US government's GCC is on the worldwide hosts; GCC High and DoD have their own.
CLOUDS = {
    "global": Cloud("login.microsoftonline.com", "graph.microsoft.com"),
    "gcc_high": Cloud("login.microsoftonline.us", "graph.microsoft.us"),
    "dod": Cloud("login.microsoftonline.us", "dod-graph.microsoft.us"),
    "china": Cloud("login.partner.microsoftonline.cn", "microsoftgraph.chinacloudapi.cn"),
}
MOST_TOKENS = 32 * 1024  # bytes read of the sign-in's answer: a token is some 2 KB
RENEW = 300.0  # seconds before its end a token is not used any more
LONGEST = 24 * 3600.0  # ...and seconds it is used for at the most, whatever was said (Microsoft's last 60 to 90 minutes)
SAID_BEFORE = (30, 14, 7, 3, 1, 0)  # days before the client secret's end on which it is said

_ID = re.compile(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}")
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_DOMAIN = re.compile(rf"(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})+")
_SECRET = re.compile(r"[\x21-\x7e]{8,200}")
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_TOKEN = re.compile(r"[\x21-\x7e]{8,16384}")


# --- what is typed ---------------------------------------------------------------------------------------------------


def check_cloud(value: str) -> str:
    if (value or "global") not in CLOUDS:
        raise ValueError("Microsoft's cloud is global, gcc_high, dod or china")
    return value or "global"


def check_tenant(value: str) -> str:
    if not (_ID.fullmatch(value) or _DOMAIN.fullmatch(value)):
        raise ValueError("Enter the tenant: the Directory (tenant) ID Microsoft Entra shows, or a domain of it, as example.onmicrosoft.com")
    return value.lower()


def check_client(value: str) -> str:
    if not _ID.fullmatch(value):
        raise ValueError("Enter the Application (client) ID Microsoft Entra shows for the application, as 00001111-aaaa-2222-bbbb-3333cccc4444")
    return value.lower()


def check_secret(value: str) -> str:
    if _ID.fullmatch(value):
        raise ValueError("That is the ID of the client secret. Enter what Microsoft Entra shows in the column Value, once, when the secret is made")
    if not _SECRET.fullmatch(value):
        raise ValueError("A client secret is the 40 or so letters, digits and signs of the column Value, without a blank")
    return value


def check_expires(value: str) -> str:
    if days_left(value) is None:
        raise ValueError("Enter the day the client secret ends, as Microsoft Entra shows it beside the secret (Expires): year, month and day, as 2027-06-30")
    return value


def object_id(value: str) -> bool:
    """Whether a mailbox is given by its object ID, which names it whatever its address becomes."""
    return _ID.fullmatch(value) is not None


# --- the end of the client secret ------------------------------------------------------------------------------------


def today() -> datetime.date:
    return datetime.date.today()


def days_left(expires: Any) -> int | None:
    """Days until this day (YYYY-MM-DD) by the wall's own calendar: 0 on it, less once it is over. None for what is no day."""
    if not isinstance(expires, str) or not _DAY.fullmatch(expires):
        return None
    try:
        return (datetime.date.fromisoformat(expires) - today()).days
    except ValueError:
        return None


def step(days: int) -> int | None:
    """Which of the days it is said on was reached last with so many days left: one of SAID_BEFORE, or -1 once it is over;
    None where it is too early to say anything."""
    if days < 0:
        return -1
    return min((each for each in SAID_BEFORE if days <= each), default=None)


def _a_step(value: Any) -> bool:
    return value is None or (type(value) is int and value in (*SAID_BEFORE, -1))


def said_of(kept: Any, expires: str) -> dict[str, Any]:
    """What was said of the end on this day (`expires`): {"expires": the day, "logged": the step last said in the activity log,
    "mailed": the one last mailed, None for none yet}. `kept` itself, where it is that. Else (another day was typed, nothing is
    written down, or something else) it begins now: a step reached before this day is not said any more, one of this very day is."""
    if isinstance(kept, dict) and kept.get("expires") == expires and all(name in kept and _a_step(kept[name]) for name in ("logged", "mailed")):
        return kept
    days = days_left(expires)
    reached = step(days) if days is not None else None
    before = None if reached == days else reached
    return {"expires": expires, "logged": before, "mailed": before}


def later(reached: int | None, said: int | None) -> bool:
    """Whether a step is one to say after the one said last. (Not one before it: a clock set back brings nothing new.)"""
    return reached is not None and (said is None or reached < said)


def ending(expires: str, days: int) -> tuple[str, str]:
    """What is mailed of a client secret that ends soon: the subject and the text."""
    when = "today" if days <= 0 else "tomorrow" if days == 1 else f"in {days} days"
    return f"Mail alerts stop on {expires}: the client secret of Microsoft 365 ends {when}", (
        "qKVM sends its mail alerts through Microsoft 365 with a client secret. After that day Microsoft takes no mail with it, and "
        "alerts no longer reach you by mail.\n"
        "To go on: in the Microsoft Entra admin center, open App registrations, the application of qKVM, Certificates & secrets, and "
        "make a new client secret. Then, in qKVM, open Settings, Alerts, this destination, and enter its value and the day it ends. "
        "The old secret can be deleted after a test mail has arrived."
    )


# --- sending ---------------------------------------------------------------------------------------------------------


@dataclass
class Letter:
    """An alert as a mail of Microsoft 365: who signs in where, the mailbox it goes out from, and the message as JSON."""

    cloud: Cloud
    tenant: str
    client: str
    secret: str = field(repr=False)
    mailbox: str
    body: bytes = field(repr=False)

    @property
    def mark(self) -> str:
        """Whose token it takes: another cloud, tenant, application or secret is another sign-in."""
        return hashlib.sha256(json.dumps([*self.cloud, self.tenant, self.client, self.secret]).encode()).hexdigest()


def letter(config: Mapping[str, Any], secrets: Mapping[str, str], title: str, text: str) -> Letter:
    # (Text only, and no copy among the mailbox's sent items: nobody looks after them, and a mailbox that is full sends
    # nothing any more. No line break gets into the subject, and what a name holds is a string of JSON.)
    said = {
        "message": {
            "subject": " ".join(title.split())[:200], "body": {"contentType": "Text", "content": text},
            "toRecipients": [{"emailAddress": {"address": address}} for address in config.get("to", [])],
        },
        "saveToSentItems": False,
    }  # fmt: skip
    cloud = CLOUDS[str(config.get("cloud", "global"))]
    return Letter(
        cloud, str(config.get("tenant", "")), str(config.get("client_id", "")), secrets.get("client_secret", ""), str(config.get("sender", "")),
        json.dumps(said).encode("ascii"),
    )  # fmt: skip


@dataclass
class Answer:
    """How Microsoft answered: whether it took the mail; whether another try is worth it; the reply that said so, the words
    in it, and what to do about them (a sentence of qKVM's own). `token`: to be taken out of all that is shown of it."""

    ok: bool
    again: bool
    reply: egress.Reply
    words: str = ""
    advice: str = ""
    token: str = field(default="", repr=False)


def _json(reply: egress.Reply) -> dict[str, Any]:
    try:
        said = json.loads(reply.body)
    except (ValueError, RecursionError):
        return {}
    return said if isinstance(said, dict) else {}


def _plain(reply: egress.Reply) -> str:
    return reply.body.decode("utf-8", "replace")


def _busy(status: int) -> bool:
    return status in (408, 429) or status >= 500


def no_token(reply: egress.Reply) -> Answer:
    """What a sign-in's answer without a token says. Decided by its status and OAuth's `error`; Entra's own number and words
    (their first line: ids and the time come after it) are for the reader."""
    if 200 <= reply.status < 300:
        return Answer(False, False, reply, "", "Microsoft's sign-in answered without a token qKVM can use.")
    said = _json(reply)
    error, described = said.get("error"), said.get("error_description")
    word = error if isinstance(error, str) else ""
    described = re.split(r"\s*Trace ID:", described, maxsplit=1)[0] if isinstance(described, str) else ""
    words = ": ".join(each for each in (word, described) if each) or _plain(reply)
    if _busy(reply.status) or word == "temporarily_unavailable":
        return Answer(False, True, reply, words)
    if word == "invalid_client":
        advice = (
            "Microsoft did not take the client secret: it is wrong, or it has expired. Make a new one in Microsoft Entra "
            "(App registrations, Certificates & secrets) and enter its value here."
        )
    elif word == "unauthorized_client":
        advice = "Microsoft does not know the application in that tenant. Check the tenant and the application ID."
    else:
        advice = "Microsoft did not sign the application in. Check the cloud, the tenant and the application ID."
    return Answer(False, False, reply, words, advice)


def taken(reply: egress.Reply, token: str) -> Answer:
    """What Graph's answer to a mail says."""
    if 200 <= reply.status < 300:
        return Answer(True, False, reply, token=token)
    error = _json(reply).get("error")
    said = [error.get(name) for name in ("code", "message")] if isinstance(error, dict) else []
    words = ": ".join(each for each in said if isinstance(each, str) and each) or _plain(reply)
    if _busy(reply.status):
        return Answer(False, True, reply, words, token=token)
    advice = {
        401: "Microsoft Graph did not take the application's sign-in. Check the cloud and the tenant.",
        403: "The application may not send from this mailbox: in Exchange Online it needs the role Application Mail.Send with this mailbox "
        "in its scope. A change there can take up to two hours to count.",
        404: "Microsoft 365 does not know this mailbox. Check the address the mails are sent from.",
    }.get(reply.status, "")
    return Answer(False, False, reply, words, advice, token)


def now() -> float:
    return time.monotonic()


@dataclass
class _Token:
    mark: str  # whose it is (Letter.mark)
    value: str = field(repr=False)
    until: float  # by `now`


class Sender:
    """Sends letters, and keeps each destination's token in memory until shortly before its end, or until it is to be
    forgotten: the wall locks itself, or the destination is switched off, changed or gone."""

    def __init__(self) -> None:
        self._tokens: dict[str, _Token] = {}  # destination id -> its token
        self._forgot = 0  # how often tokens were to be forgotten: one asked for before that, and given after, is not kept

    def forget(self, destination_id: str | None = None) -> None:
        """This destination's token is forgotten; None: every one's."""
        self._forgot += 1
        if destination_id is None:
            self._tokens.clear()
        else:
            self._tokens.pop(destination_id, None)

    def tidy(self) -> None:
        """Tokens that are not used any more, as they end, are forgotten."""
        for destination_id, token in list(self._tokens.items()):
            if now() >= token.until:
                del self._tokens[destination_id]

    async def send(
        self, destination_id: str, sent: Letter, *, own: Collection[str], own_ports: Collection[int], still: Callable[[], bool] | None = None
    ) -> Answer:
        """One attempt. With a token from memory that is refused (401, 403) a new one is asked for, once: what an application
        may do is written in its token as it is made, and a right given since is not in it. (Not with one just made, and
        not a second time: Microsoft stops an application that asks for tokens over and over.) egress.Refused, NotReached
        and Withheld as egress.request raises them; the first with what to look at."""
        forgot = self._forgot

        async def asked(url: str, body: bytes, headers: Mapping[str, str], most: int) -> egress.Reply:
            try:
                # (private_ok None: neither the secret nor a token goes to an address inside a network, and no switch says otherwise.)
                return await egress.request("POST", url, body, headers, private_ok=None, own=own, own_ports=own_ports, most=most, https_only=True, still=still)
            except egress.Refused as ex:
                raise egress.Refused(
                    f"{ex}. The name is Microsoft's: look at what answers for it here, this network's DNS server or a filter. Nothing was sent there."
                ) from ex

        async def signed_in() -> str | Answer:
            form = {"client_id": sent.client, "scope": f"https://{sent.cloud.graph}/.default", "client_secret": sent.secret, "grant_type": "client_credentials"}
            asked_at = now()
            reply = await asked(
                f"https://{sent.cloud.login}/{sent.tenant}/oauth2/v2.0/token", urlencode(form).encode("ascii"),
                {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}, MOST_TOKENS,
            )  # fmt: skip
            said = _json(reply) if 200 <= reply.status < 300 else {}
            token, kind, lasts = said.get("access_token"), said.get("token_type"), said.get("expires_in")
            if not (isinstance(token, str) and _TOKEN.fullmatch(token) and isinstance(kind, str) and kind.lower() == "bearer"):
                return no_token(reply)
            # (An end that is no number of seconds is no end to count on: the token is used for this mail, and not kept.)
            until = asked_at + min(float(min(lasts, 10**9)), LONGEST) - RENEW if isinstance(lasts, int) and not isinstance(lasts, bool) else 0.0
            self._tokens.pop(destination_id, None)
            if until > now() and forgot == self._forgot:
                self._tokens[destination_id] = _Token(sent.mark, token, until)
            return token

        async def mailed(token: str) -> Answer:
            url = f"https://{sent.cloud.graph}/v1.0/users/{quote(sent.mailbox, safe='@')}/sendMail"
            reply = await asked(url, sent.body, {"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Accept": "application/json"}, egress.MOST_READ)
            if reply.status in (401, 403):
                self._tokens.pop(destination_id, None)
            return taken(reply, token)

        kept = self._tokens.get(destination_id)
        if kept is not None and kept.mark == sent.mark and now() < kept.until:
            answer = await mailed(kept.value)
            if answer.reply.status not in (401, 403):
                return answer
        token = await signed_in()
        return token if isinstance(token, Answer) else await mailed(token)
