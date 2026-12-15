"""Conservative Go semantic-version interval evaluation (no SCA inference)."""

import re


_NUMBER = r"(0|[1-9][0-9]*)"
_GO_TOOLCHAIN = re.compile(r"go" + _NUMBER + r"\." + _NUMBER
                           + r"(?:\." + _NUMBER + r"|(beta|rc)([1-9][0-9]*))?")


def normalize_goversion(value):
    """Translate an official Go toolchain release name to the profile's Go version notation."""
    if value == "go1":
        return "v1.0.0"
    match = _GO_TOOLCHAIN.fullmatch(value) if isinstance(value, str) else None
    if not match:
        return None
    major, minor, patch, stage, number = match.groups()
    if stage:
        return f"v{major}.{minor}.0-{stage}.{number}"
    if patch is None:
        # Starting with Go 1.21, go1.N is a language version, not a release tag.
        if major != "1" or len(minor) > 2 or int(minor) >= 21:
            return None
        patch = "0"
    return f"v{major}.{minor}.{patch}"


VERSION = re.compile(
    r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?", re.ASCII)


def parse_version(value):
    if not isinstance(value, str):
        raise ValueError("A selected canonical Go version is required")
    match = VERSION.fullmatch(value)
    if not match:
        raise ValueError(f"Unsupported/noncanonical Go version: {value}")
    prerelease = match[4].split(".") if match[4] else []
    if any(part.isdigit() and len(part) > 1 and part.startswith("0") for part in prerelease):
        raise ValueError(f"Invalid numeric prerelease: {value}")
    return tuple(int(match[i]) for i in (1, 2, 3)), prerelease


def compare_versions(a, b):
    aa, ap = parse_version(a)
    bb, bp = parse_version(b)
    if aa != bb:
        return (aa > bb) - (aa < bb)
    if not ap or not bp:
        return (not ap) - (not bp)
    for left, right in zip(ap, bp):
        if left == right:
            continue
        if left.isdigit() and right.isdigit():
            return (int(left) > int(right)) - (int(left) < int(right))
        if left.isdigit() != right.isdigit():
            return -1 if left.isdigit() else 1
        return (left > right) - (left < right)
    return (len(ap) > len(bp)) - (len(ap) < len(bp))


def interval_contains(version, interval):
    """Use the same Go comparator for the selected version and fixed releases."""
    inside = True
    lower, upper = interval.get("lower"), interval.get("upper")
    if lower:
        cmp = compare_versions(version, lower["value"])
        inside &= cmp > 0 or (cmp == 0 and lower["inclusive"])
    if upper:
        cmp = compare_versions(version, upper["value"])
        inside &= cmp < 0 or (cmp == 0 and upper["inclusive"])
    return bool(inside)


def affected_version(version, affected):
    """Return a decision only for a supported, nonhypothetical, consistent range.

    Diagnostic pointers are relative to the profile's affected object. The
    integration layer supplies its full profile location without losing them.
    """
    diagnostics = []
    if affected.get("support", {}).get("basis") == "hypothesis":
        diagnostics.append({"code": "profile_hypothesis", "pointer": "/support/basis",
                            "message": "The affected range is only a profile hypothesis"})
    try:
        if affected.get("scheme") != "go":
            raise ValueError("Only affected.scheme=go is implemented")
        if affected.get("mode") == "all":
            parse_version(version)
            if diagnostics:
                return {"value": "UNKNOWN", "reason": diagnostics[0]["message"], "diagnostics": diagnostics}
            return {"value": "TRUE", "reason": "Profile marks all versions of this exact module affected"}
        intervals = affected.get("intervals", [])
        if affected.get("mode") != "ranges" or not intervals:
            raise ValueError("No supported version intervals")
        for interval in intervals:
            lower, upper = interval.get("lower"), interval.get("upper")
            if not lower and not upper:
                raise ValueError("Unbounded interval must use affected.mode=all")
            for bound in (lower, upper):
                if bound:
                    parse_version(bound["value"])
            if lower and upper:
                order = compare_versions(lower["value"], upper["value"])
                if order > 0 or (order == 0 and not (lower["inclusive"] and upper["inclusive"])):
                    raise ValueError("Invalid/empty affected interval")
        for ri, release in enumerate(affected.get("fixed_releases", [])):
            parse_version(release)
            for ii, interval in enumerate(intervals):
                if interval_contains(release, interval):
                    diagnostics.append({"code": "fixed_release_affected", "pointer": f"/fixed_releases/{ri}",
                                        "release": release, "interval_index": ii,
                                        "interval_pointer": f"/intervals/{ii}",
                                        "message": f"Fixed release {release} is included in affected interval {ii}"})
        if diagnostics:
            return {"value": "UNKNOWN", "reason": "; ".join(d["message"] for d in diagnostics),
                    "diagnostics": diagnostics}
        parse_version(version)
        matches = [interval_contains(version, interval) for interval in intervals]
        return {"value": "TRUE" if any(matches) else "FALSE",
                "reason": "Selected build version is " + ("inside" if any(matches) else "outside") +
                          " the union of profile intervals",
                "interval_matches": matches}
    except (ValueError, KeyError, TypeError) as exc:
        return {"value": "UNKNOWN", "reason": str(exc), **({"diagnostics": diagnostics} if diagnostics else {})}
