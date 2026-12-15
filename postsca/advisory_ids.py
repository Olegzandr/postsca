"""Public vulnerability identifiers accepted by the profile registry."""

import re


CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.ASCII)
GO = re.compile(r"GO-[0-9]{4}-[0-9]{4,}", re.ASCII)
GHSA = re.compile(r"GHSA-[23456789cfghjmpqrvwx]{4}(?:-[23456789cfghjmpqrvwx]{4}){2}", re.ASCII)
ID_PRIORITY = {"CVE": 0, "GO": 1, "GHSA": 2}


def canonical_id(value):
    if not isinstance(value, str) or not value.isascii():
        return None
    value = value.strip().upper()
    if CVE.fullmatch(value) or GO.fullmatch(value):
        return value
    if value.startswith("GHSA-"):
        value = "GHSA-" + value[5:].lower()
        if GHSA.fullmatch(value):
            return value
    return None


def finding_ids(finding):
    """Return distinct supported IDs in CVE, Go, GHSA order."""
    aliases = finding.get("aliases", [])
    values = [finding.get("cve"), finding.get("advisory_id"), finding.get("vulnerability_id")]
    if isinstance(aliases, list):
        values.extend(aliases)
    identifiers = {identifier for value in values if (identifier := canonical_id(value))}
    return tuple(sorted(identifiers, key=lambda value: (ID_PRIORITY[value.partition("-")[0]], value)))


def entry_id(entry):
    """Read either supported spelling of a validated registry key."""
    return entry.get("advisory_id") or entry.get("cve")
