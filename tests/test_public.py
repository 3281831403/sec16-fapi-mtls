"""Public acceptance tests for certificate bound tokens."""

from __future__ import annotations

import hashlib

import pytest

from fapimtls import (
    STAGES,
    bind_confirmation,
    check_claims,
    compile_policy,
    grant,
    parse_cert,
    profile,
    run_mtls,
    verify_chain,
)

CONFIRM = "x5t#S256"


def doc(**over):
    raw = {
        "trust_anchors": ["cn=anchor", "cn=root"],
        "audience": "https://api.example",
        "scopes": ["read:orders", "write:orders"],
        "max_lifetime": 300,
        "clock_skew": 5,
        "require_client_auth": True,
    }
    raw.update(over)
    return {"tls": raw}


def cert(**over):
    raw = {
        "subject": "cn=leaf",
        "issuer": "cn=inter",
        "serial": "0a1b2c3d",
        "not_before": 900,
        "not_after": 1200,
        "san": ["api.example"],
        "key_usage": ["digitalSignature", "clientAuth"],
        "der": "d" * 64,
    }
    raw.update(over)
    return raw


def middle(**over):
    raw = {
        "subject": "cn=inter",
        "issuer": "cn=root",
        "serial": "11223344",
        "not_before": 900,
        "not_after": 1200,
        "san": ["api.example"],
        "key_usage": ["clientAuth"],
        "der": "m" * 64,
    }
    raw.update(over)
    return raw


def root(**over):
    raw = {
        "subject": "cn=root",
        "issuer": "cn=anchor",
        "serial": "55667788",
        "not_before": 900,
        "not_after": 1200,
        "san": ["api.example"],
        "key_usage": ["clientAuth"],
        "der": "r" * 64,
    }
    raw.update(over)
    return raw


def leaf_thumbprint():
    return hashlib.sha256(("d" * 64).encode("ascii")).hexdigest()[:32]


def parsed(**over):
    return compile_policy(doc(**over))


def certed(**over):
    return parse_cert(parsed(), cert(**over))


def verified(now=1000, **over):
    return verify_chain(certed(), [cert(**over), middle(), root()], now)


def token(**over):
    raw = {
        "cnf": {CONFIRM: leaf_thumbprint()},
        "scope": ["write:orders", "read:orders"],
        "exp": 1200,
        "iat": 950,
        "aud": "https://api.example",
    }
    raw.update(over)
    return raw


def bound(**over):
    return bind_confirmation(verified(), token(**over))


def claimed(now=1000, **over):
    return check_claims(bound(**over), now)


def test_chain_validity_edges_are_inclusive():
    assert verified(now=900)["state"] == "verified"
    assert verified(now=1200)["state"] == "verified"
    assert verified(now=1201)["reason"] == "validity"


def test_chain_length_is_bounded():
    extra = root(subject="cn=anchor", issuer="cn=anchor2")
    state = run_mtls(doc(), cert(), [cert(), middle(), root(), extra], token(), ["read:orders"], 1000)
    assert state["state"] == "rejected" and state["stage"] == "chain"


def test_confirmation_object_is_exact_and_case_sensitive():
    upper = bind_confirmation(verified(), token(cnf={CONFIRM: leaf_thumbprint().upper()}))
    assert upper["state"] == "skipped" and upper["reason"] == "thumbprint"
    with pytest.raises(ValueError):
        bind_confirmation(verified(), token(cnf={CONFIRM: leaf_thumbprint(), "kid": "k1"}))


def test_claim_window_upper_edge_is_inclusive():
    assert check_claims(bound(exp=1000), 1000)["state"] == "claimed"
    assert check_claims(bound(exp=1000), 1001)["reason"] == "window"


def test_grant_never_leaves_the_policy():
    stolen = check_claims(bound(scope=["admin:orders"]), 1000)
    assert grant(stolen, ["admin:orders"])["reason"] == "scope"
    ok = grant(claimed(), ["write:orders", "read:orders"])
    assert ok["state"] == "issued" and ok["token_type"] == "mtls"
    assert ok["scope"] == ["write:orders", "read:orders"]