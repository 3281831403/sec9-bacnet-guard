"""Public smoke tests for BACnet/IP guarding."""

from __future__ import annotations

import hashlib

import pytest

from bacnet_guard import (
    audit_id,
    check_instance,
    check_service,
    decide,
    evaluate,
    parse_allowlist,
    parse_packet,
    trusted,
)

PACKET = "src=10.1.2.3; service=ReadProperty; device=1234"
ALLOWLIST = "192.168.1.0/24,10.0.0.0/8"


def held(stage, reason, audit=None, decision=None, trusted_flag=None):
    return {
        "verdict": "none",
        "stage": stage,
        "reason": reason,
        "audit": audit,
        "decision": decision,
        "trusted": trusted_flag,
    }


def test_packet_parsing_is_strict() -> None:
    parsed = parse_packet(PACKET)
    assert parsed["src"] == "10.1.2.3"
    assert parsed["service"] == "readproperty"
    assert parsed["device"] == "1234"
    with pytest.raises(ValueError):
        parse_packet(PACKET + "; device=7")
    with pytest.raises(ValueError):
        parse_packet(PACKET + "; zone=1")
    with pytest.raises(ValueError):
        parse_packet("src=10.0.0.256; service=readproperty; device=1")
    with pytest.raises(ValueError):
        parse_packet("src=10.0.0.1; service=readproperty")


def test_instance_and_service_bounds() -> None:
    assert check_instance("0") == 0
    assert check_instance("4194302") == 4194302
    assert check_service("WhoIs") == "whois"
    for bad in ("4194303", "9999999", "-1", "007", "1e3"):
        with pytest.raises(ValueError):
            check_instance(bad)
    with pytest.raises(ValueError):
        check_service("reboot")


def test_allowlist_is_sorted_and_prefix_exact() -> None:
    assert parse_allowlist(ALLOWLIST) == (("10.0.0.0", 8), ("192.168.1.0", 24))
    assert parse_allowlist("0.0.0.0/0") == (("0.0.0.0", 0),)
    with pytest.raises(ValueError):
        parse_allowlist("10.0.0.0/33")
    acl = parse_allowlist("10.0.0.0/8,192.168.1.0/24")
    assert trusted("10.9.9.9", acl) is True
    assert trusted("192.168.1.44", acl) is True
    assert trusted("192.168.2.44", acl) is False
    assert trusted("11.0.0.1", acl) is False
    assert trusted("10.200.0.1", parse_allowlist("10.0.0.0/32")) is False


def test_service_policy_uses_trust_and_budget() -> None:
    assert decide("readproperty", False, 0) == "allow"
    assert decide("readpropertymultiple", False, 0) == "allow"
    assert decide("writeproperty", False, 5) == "deny"
    assert decide("writeproperty", True, 0) == "allow"
    assert decide("deleteobject", False, 9) == "deny"
    assert decide("whois", False, 0) == "deny"
    assert decide("whois", False, 1) == "allow"


def test_audit_identifier_and_pipeline() -> None:
    packet = parse_packet(PACKET)
    expected = hashlib.sha256(
        "|".join(("10.1.2.3", "readproperty", "1234")).encode("ascii")).hexdigest()
    assert audit_id(packet) == expected
    assert audit_id(parse_packet("src=10.1.2.3; service=readproperty; device=1235")) != expected
    assert evaluate(PACKET, {"allowlist": ALLOWLIST, "budget": 1}) == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "audit": expected,
        "decision": "allow",
        "trusted": True,
    }
    denied = evaluate("src=192.168.1.9; service=WriteProperty; device=9",
                      {"allowlist": "10.0.0.0/8", "budget": 1})
    assert denied == held("policy", "denied", trusted_flag=False)
    assert evaluate("src=10.1.2.3; service=whois; device=9",
                    {"allowlist": ALLOWLIST, "budget": 0}) == held(
        "policy", "denied", trusted_flag=True)