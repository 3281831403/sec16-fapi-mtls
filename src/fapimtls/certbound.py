"""FAPI style mutual TLS certificate bound access tokens.

Stages advance in order: TLS policy parse, leaf certificate parse, chain
verification, confirmation binding, claim window, scope grant.  A chain that
fails any link stops before the token is even looked at, so a bad certificate
can never influence the granted scope.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid mtls binding"
STAGES = ("parse", "cert", "chain", "bind", "claims", "grant")
USAGES = ("digitalSignature", "keyEncipherment", "clientAuth")
CONFIRM = "x5t#S256"
NAME = re.compile(r"^cn=[a-z0-9][a-z0-9.-]{2,62}$")
SERIAL = re.compile(r"^[0-9a-f]{8,40}$")
DER = re.compile(r"^[A-Za-z0-9_-]{64,128}$")
SAN = re.compile(r"^[a-z0-9.-]+$")
ORIGIN = re.compile(r"^https://[a-z0-9][a-z0-9.-]*[a-z0-9]$")
SCOPE = re.compile(r"^[a-z][a-z0-9:._-]{2,31}$")
THUMB = re.compile(r"^[0-9a-fA-F]{32}$")
MIN_LIFETIME = 60
MAX_LIFETIME = 600
MAX_SKEW = 10
MAX_CHAIN = 3
MAX_SCOPES = 4
CERT_KEYS = (
    "subject",
    "issuer",
    "serial",
    "not_before",
    "not_after",
    "san",
    "key_usage",
    "der",
)


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "accepted": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "accepted": False,
        "reason": reason,
    }


def profile():
    """Report the stage order and the numeric envelopes of the profile."""
    return {
        "stages": list(STAGES),
        "usages": list(USAGES),
        "confirm": CONFIRM,
        "lifetime": [MIN_LIFETIME, MAX_LIFETIME],
        "skew": [0, MAX_SKEW],
        "chain": [1, MAX_CHAIN],
    }


def compile_policy(document):
    """Validate the mTLS policy document."""
    if not isinstance(document, dict) or set(document) != {"tls"}:
        _fail()
    raw = _exact(
        document["tls"],
        ("trust_anchors", "audience", "scopes", "max_lifetime", "clock_skew", "require_client_auth"),
    )
    anchors = []
    for item in _items(raw["trust_anchors"], 1, 3):
        text = _text(item, 71)
        if NAME.match(text) is None or text in anchors:
            _fail()
        anchors.append(text)
    audience = _text(raw["audience"], 64)
    if ORIGIN.match(audience) is None:
        _fail()
    scopes = []
    for item in _items(raw["scopes"], 1, MAX_SCOPES):
        text = _text(item, 32)
        if SCOPE.match(text) is None or text in scopes:
            _fail()
        scopes.append(text)
    lifetime = _int(raw["max_lifetime"], MIN_LIFETIME, MAX_LIFETIME)
    skew = _int(raw["clock_skew"], 0, MAX_SKEW)
    if not isinstance(raw["require_client_auth"], bool):
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "trust_anchors": anchors,
        "audience": audience,
        "scopes": scopes,
        "max_lifetime": lifetime,
        "clock_skew": skew,
        "require_client_auth": raw["require_client_auth"],
    }


def parse_cert(parsed, cert):
    """Validate the leaf certificate and derive its confirmation thumbprint."""
    if parsed.get("state") != "parsed":
        return parsed
    leaf = _exact(cert, CERT_KEYS)
    for key in ("subject", "issuer"):
        if NAME.match(_text(leaf[key], 71)) is None:
            _fail()
    if SERIAL.match(_text(leaf["serial"], 40, 8)) is None:
        _fail()
    _int(leaf["not_before"], 0, 10 ** 9)
    _int(leaf["not_after"], 0, 10 ** 9)
    if leaf["not_after"] <= leaf["not_before"]:
        _fail()
    names = []
    for item in _items(leaf["san"], 1, 3):
        text = _text(item, 64)
        if SAN.match(text) is None:
            _fail()
        if "." not in text:
            _fail()
        if text in names:
            _fail()
        names.append(text)
    usages = []
    for item in _items(leaf["key_usage"], 1, 3):
        if item not in USAGES or item in usages:
            _fail()
        usages.append(item)
    der = _text(leaf["der"], 128, 64)
    if DER.match(der) is None:
        _fail()
    thumbprint = hashlib.sha256(der.encode("ascii")).hexdigest()[:32]
    state = dict(parsed)
    state.update(
        {
            "state": "certed",
            "stage": "cert",
            "stages": list(STAGES[:2]),
            "thumbprint": thumbprint,
            "leaf": leaf,
            "san": names,
            "usages": usages,
        }
    )
    return state


def verify_chain(certed, chain, now):
    """Verify length, validity, linkage, leaf usage and the trust anchor."""
    if certed.get("state") != "certed":
        return certed
    entries = _items(chain, 1, MAX_CHAIN)
    stamp = _int(now, 0, 10 ** 9)
    leaf = certed["leaf"]
    if entries[0] != leaf:
        return _skip("chain", "leaf")
    parsed_chain = []
    for item in entries:
        cert = _exact(item, CERT_KEYS)
        for key in ("subject", "issuer"):
            if NAME.match(_text(cert[key], 71)) is None:
                _fail()
        if SERIAL.match(_text(cert["serial"], 40, 8)) is None:
            _fail()
        _int(cert["not_before"], 0, 10 ** 9)
        _int(cert["not_after"], 0, 10 ** 9)
        parsed_chain.append(cert)
    for cert in parsed_chain:
        if stamp < cert["not_before"]:
            return _skip("chain", "validity")
        if stamp > cert["not_after"]:
            return _skip("chain", "validity")
    for index in range(1, len(parsed_chain)):
        if parsed_chain[index]["subject"] != parsed_chain[index - 1]["issuer"]:
            return _skip("chain", "linkage")
    if parsed_chain[-1]["issuer"] not in certed["trust_anchors"]:
        return _skip("chain", "anchor")
    if "digitalSignature" not in certed["usages"]:
        return _skip("chain", "usage")
    if certed["require_client_auth"] and "clientAuth" not in certed["usages"]:
        return _skip("chain", "usage")
    state = dict(certed)
    state.update(
        {
            "state": "verified",
            "stage": "chain",
            "stages": list(STAGES[:3]),
            "chain": parsed_chain,
            "now": stamp,
        }
    )
    return state


def bind_confirmation(verified, token):
    """Bind the presented token to the certificate confirmation claim."""
    if verified.get("state") != "verified":
        return verified
    claims = _exact(token, ("cnf", "scope", "exp", "iat", "aud"))
    cnf = _exact(claims["cnf"], (CONFIRM,))
    thumb = cnf[CONFIRM]
    if not isinstance(thumb, str) or THUMB.match(thumb) is None:
        _fail()
    if thumb != verified["thumbprint"]:
        return _skip("bind", "thumbprint")
    scopes = []
    for item in _items(claims["scope"], 1, MAX_SCOPES):
        text = _text(item, 32)
        if SCOPE.match(text) is None or text in scopes:
            _fail()
        scopes.append(text)
    state = dict(verified)
    state.update(
        {
            "state": "bound",
            "stage": "bind",
            "stages": list(STAGES[:4]),
            "granted": scopes,
            "iat": _int(claims["iat"], 0, 10 ** 9),
            "exp": _int(claims["exp"], 0, 10 ** 9),
            "aud": claims["aud"],
        }
    )
    return state


def check_claims(bound, now):
    """Check the token window, its lifetime and its audience."""
    if bound.get("state") != "bound":
        return bound
    stamp = _int(now, 0, 10 ** 9)
    if bound["aud"] != bound["audience"]:
        return _skip("claims", "audience")
    if bound["exp"] - bound["iat"] > bound["max_lifetime"]:
        return _skip("claims", "lifetime")
    if stamp < bound["iat"] - bound["clock_skew"]:
        return _skip("claims", "window")
    if stamp > bound["exp"]:
        return _skip("claims", "window")
    state = dict(bound)
    state.update(
        {
            "state": "claimed",
            "stage": "claims",
            "stages": list(STAGES[:5]),
            "now": stamp,
        }
    )
    return state


def grant(claimed, requested):
    """Grant the intersection in token order, never beyond the policy."""
    if claimed.get("state") != "claimed":
        return claimed
    asked = []
    for item in _items(requested, 1, MAX_SCOPES):
        text = _text(item, 32)
        if SCOPE.match(text) is None or text in asked:
            _fail()
        asked.append(text)
    chosen = []
    for text in claimed["granted"]:
        if text not in claimed["scopes"]:
            return _skip("grant", "scope")
        if text in asked:
            chosen.append(text)
    if not chosen:
        return _skip("grant", "scope")
    digest = hashlib.sha256(
        "{}:{}:{}".format(claimed["thumbprint"], claimed["exp"], ",".join(chosen)).encode("ascii")
    ).hexdigest()[:24]
    return {
        "state": "issued",
        "stage": "grant",
        "stages": list(STAGES),
        "access_token": "at_" + digest,
        "token_type": "mtls",
        "scope": chosen,
        "exp": claimed["exp"],
        CONFIRM: claimed["thumbprint"],
    }


def run_mtls(document, cert, chain, token, requested, now):
    """Drive parse, cert, chain, bind, claims and grant in order."""
    try:
        parsed = compile_policy(document)
        stamp = _int(now, 0, 10 ** 9)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_policy")
    try:
        certed = parse_cert(parsed, cert)
    except (ValueError, TypeError, KeyError):
        return _rejected("cert", "malformed_cert")
    if certed["state"] != "certed":
        return certed
    try:
        verified = verify_chain(certed, chain, stamp)
    except (ValueError, TypeError, KeyError):
        return _rejected("chain", "malformed_chain")
    if verified["state"] != "verified":
        return verified
    try:
        bound = bind_confirmation(verified, token)
    except (ValueError, TypeError, KeyError):
        return _rejected("bind", "malformed_token")
    if bound["state"] != "bound":
        return bound
    try:
        claimed = check_claims(bound, stamp)
    except (ValueError, TypeError, KeyError):
        return _rejected("claims", "malformed_claims")
    if claimed["state"] != "claimed":
        return claimed
    try:
        return grant(claimed, requested)
    except (ValueError, TypeError, KeyError):
        return _rejected("grant", "malformed_request")