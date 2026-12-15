"""Conservative applicability of source-reviewed open areas."""
from .versions import interval_contains


LIMITED_MODE = "limited_component_scope"
LIMITED_SCHEMA = "0.4.25"


def check_open_areas(profile, component, applicability, context):
    """An area can be cleared only by its reviewed version or target observation."""
    status = applicability["value"]
    version = applicability.get("confirmed_version")
    areas = []
    for index, area in enumerate(profile["coverage"].get("open_areas", [])):
        if area["component"] != component["id"]:
            continue
        item = {**area, "profile_pointer": f"/coverage/open_areas/{index}"}
        if area["kind"] == "scenario":
            item.update(relevance="FALSE" if status == "FALSE" else "UNKNOWN",
                        reason_code="outside_affected_versions" if status == "FALSE" else "scenario_scope_open")
        elif version and not interval_contains(version, area["versions"]):
            item.update(relevance="FALSE", reason_code="outside_open_version_scope")
        elif version and area.get("protection"):
            protection = area["protection"]
            observations = [row for row in (context or {}).get("values", [])
                            if row["eligible"] and row["root"] == protection["root"]
                            and row["path"] == protection["path"]]
            expected = "true" if protection["value"] else "false"
            opposite = "false" if protection["value"] else "true"
            confirmed = bool(observations) and all(
                row["value_json"] == expected for row in observations)
            if observations:
                item["observation_evidence"] = {
                    "path": context["path"], "sha256": context["sha256"],
                    "snapshotted_target": {key: context[key] for key in
                                           ("target_id", "build_id", "configuration_id", "snapshot_id")},
                    "observations": observations,
                }
            disproved = bool(observations) and all(row["value_json"] == opposite for row in observations)
            code = ("protection_confirmed" if confirmed else
                    "protection_absent" if disproved else "protection_unconfirmed")
            item.update(relevance="FALSE" if confirmed else "UNKNOWN", reason_code=code)
        else:
            item.update(relevance="UNKNOWN", reason_code="version_scope_open")
        areas.append(item)
    return areas
