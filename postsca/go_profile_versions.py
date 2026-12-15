"""Equivalent Go version notation for model-generated drafts, before independent review."""
import json
import re

from .versions import parse_version


def _go_tag(value):
    if not isinstance(value, str):
        raise ValueError("Expected a version string")
    tag = value if value.startswith("v") else "v" + value
    parse_version(tag)
    return tag


def _osv_unbounded_start(upper, support, sources):
    """Recognize an OSV introduced:0 in the cited range for this exact component."""
    refs = {(r["source"], r["locator"]) for r in support["evidence"]}
    fragments = sources["fragments"]
    by_path = {(f["source_id"], f.get("locator")): f for f in fragments}
    for f in fragments:
        if ((f["source_id"], "fragment:" + f["id"]) not in refs
                or not re.fullmatch(r"/affected/[0-9]+/ranges", f.get("locator", ""))):
            continue
        package_path = f["locator"].removesuffix("/ranges") + "/package"
        package_ref = by_path.get((f["source_id"], package_path))
        if package_ref is None:
            continue
        package = json.loads(package_ref["text"])
        if package.get("ecosystem") != "Go" or package.get("name") != sources["target"]["component"]:
            continue
        for span in json.loads(f["text"]):
            if span.get("type") != "SEMVER":
                continue
            events = span["events"]
            for index, event in enumerate(events):
                if event != {"introduced": "0"}:
                    continue
                if index + 1 == len(events):
                    if upper is None:
                        return True
                    continue
                end = events[index + 1]
                for key in ("fixed", "last_affected", "limit"):
                    if set(end) == {key} and upper == {"value": _go_tag(end[key]), "inclusive": key == "last_affected"}:
                        return True
    return False


def canonicalize_generated_go_profile(profile, sources):
    """Return the original on unsupported notation; validation can report its exact location."""
    try:
        component, = profile["components"]
        affected = component["affected"]
        if (component["ecosystem"] != "Go" or component["name"] != sources["target"]["component"]
                or affected["scheme"] not in ("go", "semver") or affected["mode"] not in ("all", "ranges")
                or not isinstance(affected["fixed_releases"], list)):
            return profile
        converted = {**affected, "scheme": "go",
                     "fixed_releases": [_go_tag(tag) for tag in affected["fixed_releases"]]}
        if affected["mode"] == "ranges":
            if not isinstance(affected["intervals"], list):
                return profile
            intervals = []
            for raw in affected["intervals"]:
                if not isinstance(raw, dict):
                    return profile
                interval = dict(raw)
                if "upper" in raw:
                    interval["upper"] = {**raw["upper"], "value": _go_tag(raw["upper"]["value"])}
                if "lower" in raw:
                    lower = raw["lower"]
                    if lower["value"] == "0":
                        if (set(lower) != {"value", "inclusive"} or lower["inclusive"] is not True
                                or not _osv_unbounded_start(interval.get("upper"), affected["support"], sources)):
                            return profile
                        del interval["lower"]
                    else:
                        interval["lower"] = {**lower, "value": _go_tag(lower["value"])}
                intervals.append(interval)
            # A sole unbounded interval is the schema's mode=all. Never change an
            # originally empty/malformed interval, nor hide an unrelated interval or fixed release.
            if {} in intervals:
                if intervals != [{}] or not affected["intervals"][0] or converted["fixed_releases"]:
                    return profile
                converted.pop("intervals")
                converted["mode"] = "all"
            else:
                converted["intervals"] = intervals
    except (AttributeError, KeyError, TypeError, ValueError):
        return profile
    return {**profile, "components": [{**component, "affected": converted}]}
