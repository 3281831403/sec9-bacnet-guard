"""BACnet/IP request guarding with prefix allow lists and audit identifiers.

A packet names a source address, a service and a device instance.  Read
services pass, enumeration needs budget and write services need a trusted
source.  The audit identifier binds all three fields and is emitted only after
the policy stage accepted the packet.
"""

from __future__ import annotations

import hashlib

SERVICES = ("readproperty", "readpropertymultiple", "writeproperty",
            "createobject", "deleteobject", "whois")
WRITE_SERVICES = ("writeproperty", "createobject", "deleteobject")
READ_SERVICES = ("readproperty", "readpropertymultiple")
PACKET_FIELDS = ("src", "service", "device")
MAX_INSTANCE = 4194302
_ERROR = "invalid bacnet guard input"


def _ip(value):
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    parts = value.split(".")
    if len(parts) != 4:
        raise ValueError(_ERROR)
    numbers = []
    for part in parts:
        if not part.isascii() or not part.isdigit() or len(part) > 3:
            raise ValueError(_ERROR)
        if len(part) > 1 and part[0] == "0":
            raise ValueError(_ERROR)
        number = int(part)
        if not 0 <= number <= 255:
            raise ValueError(_ERROR)
        numbers.append(number)
    return tuple(numbers)


def _ip_number(value):
    numbers = _ip(value)
    total = 0
    for number in numbers:
        total = total * 256 + number
    return total


def check_instance(value):
    """Return the device instance from zero to four million one hundred ninety four thousand three hundred two."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    if not value.isascii() or not value.isdigit():
        raise ValueError(_ERROR)
    if len(value) > 1 and value[0] == "0":
        raise ValueError(_ERROR)
    if len(value) > 7:
        raise ValueError(_ERROR)
    number = int(value)
    if not 0 <= number <= MAX_INSTANCE:
        raise ValueError(_ERROR)
    return number


def check_service(value):
    """Return the lower case service name."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    text = value.strip().lower()
    if text not in SERVICES:
        raise ValueError(_ERROR)
    return text


def parse_packet(text):
    """Split the packet; service is normalised, the address is canonical."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    for item in text.split(";"):
        part = item.strip()
        if not part:
            raise ValueError(_ERROR)
        key, separator, value = part.partition("=")
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key not in PACKET_FIELDS:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
    for name in PACKET_FIELDS:
        if name not in fields:
            raise ValueError(_ERROR)
    src = ".".join(str(number) for number in _ip(fields["src"]))
    service = fields["service"].lower()
    return {"src": src, "service": service, "device": fields["device"]}


def parse_allowlist(text):
    """Parse prefix and length pairs; the result is sorted and unique."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    entries = set()
    for part in (item.strip() for item in text.split(",")):
        if not part:
            raise ValueError(_ERROR)
        prefix, separator, size = part.partition("/")
        if not separator:
            raise ValueError(_ERROR)
        _ip(prefix)
        size = size.strip()
        if not size.isascii() or not size.isdigit() or not 0 <= int(size) <= 32:
            raise ValueError(_ERROR)
        if len(size) > 1 and size[0] == "0":
            raise ValueError(_ERROR)
        entries.add((prefix.strip(), int(size)))
    if not entries:
        raise ValueError(_ERROR)
    return tuple(sorted(entries))


def trusted(src, allowlist):
    """Return whether the address falls inside one of the prefixes."""
    source = _ip_number(src)
    if not isinstance(allowlist, tuple) or not allowlist:
        raise ValueError(_ERROR)
    for prefix, size in allowlist:
        if not isinstance(prefix, str) or isinstance(size, bool) or not isinstance(size, int):
            raise ValueError(_ERROR)
        if not 0 <= size <= 32:
            raise ValueError(_ERROR)
        shift = 32 - size
        if (source >> shift) == (_ip_number(prefix) >> shift):
            return True
    return False


def decide(service, trusted_source, budget):
    """Return allow or deny for one service under trust and budget."""
    if service not in SERVICES:
        raise ValueError(_ERROR)
    if not isinstance(trusted_source, bool):
        raise ValueError(_ERROR)
    if isinstance(budget, bool) or not isinstance(budget, int) or budget < 0:
        raise ValueError(_ERROR)
    if service in READ_SERVICES:
        return "allow"
    if service == "whois":
        return "allow" if budget > 0 else "deny"
    return "allow" if trusted_source else "deny"


def audit_id(packet):
    """Hash the source, service and device instance."""
    if not isinstance(packet, dict):
        raise ValueError(_ERROR)
    try:
        src = packet["src"]
        service = packet["service"]
        device = packet["device"]
    except KeyError:
        raise ValueError(_ERROR) from None
    _ip(src)
    if not isinstance(service, str):
        raise ValueError(_ERROR)
    name = service.lower()
    if name not in SERVICES:
        raise ValueError(_ERROR)
    check_instance(device)
    payload = "|".join((src, name, device))
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def evaluate(text, ctx):
    """Walk parse, service, device, allowlist, trust, policy, audit, settle."""
    result = {
        "verdict": "none",
        "stage": "parse",
        "reason": "malformed",
        "audit": None,
        "decision": None,
        "trusted": None,
    }
    if not isinstance(ctx, dict):
        return result
    try:
        packet = parse_packet(text)
        budget = ctx["budget"]
        allowlist_text = ctx["allowlist"]
    except (ValueError, KeyError, TypeError):
        return result
    result["stage"] = "service"
    result["reason"] = "bad_service"
    try:
        service = check_service(packet["service"])
    except ValueError:
        return result
    result["stage"] = "device"
    result["reason"] = "bad_device"
    try:
        check_instance(packet["device"])
    except ValueError:
        return result
    result["stage"] = "allowlist"
    result["reason"] = "bad_allowlist"
    try:
        allowlist = parse_allowlist(allowlist_text)
    except (ValueError, TypeError):
        return result
    result["stage"] = "trust"
    result["reason"] = "bad_source"
    try:
        inside = trusted(packet["src"], allowlist)
    except (ValueError, TypeError):
        return result
    result["trusted"] = inside
    result["stage"] = "policy"
    result["reason"] = "denied"
    try:
        decision = decide(service, inside, budget)
    except (ValueError, TypeError):
        return result
    if decision != "allow":
        return result
    result["stage"] = "audit"
    result["reason"] = "bad_audit"
    try:
        audit = audit_id(packet)
    except (ValueError, TypeError):
        return result
    result["audit"] = audit
    result["decision"] = "allow"
    result["verdict"] = "allow"
    result["stage"] = "settle"
    result["reason"] = ""
    return result
