"""A CVE Program rejection is an identity decision, independent of a Go build."""
from .advisory_ids import CVE
from .evidence_validation import require, sha, strict_json


SCHEMA_VERSION = "0.4.19"
CATALOG_VERSION = "0.3.16"
DECISION_OWNER = "official_cve"
POLICY_VERSION = 4
OFFICIAL_RECORD = "sources/official-cve.json"


def is_rejected_profile(profile):
    return isinstance(profile, dict) and profile.get("schema_version") == SCHEMA_VERSION


def official_rejection_source(manifest, identifier, component):
    from .go_profile_sources import CVE_API, source_target

    require(CVE.fullmatch(identifier) and manifest.get("target") == source_target(identifier, component)
            and manifest.get("cve_rejected") is True, "Expected the exact official CVE rejection")
    url = CVE_API + identifier
    rows = [row for row in manifest["sources"] if row.get("record") == identifier and
            row.get("url") == url and row.get("fetch_url") == url and row.get("kind") == "database"]
    require(len(rows) == 1, "Missing unique official CVE source")
    return rows[0]


def rejection_evidence(row):
    return {"source_url": row["url"], "record_sha256": row["sha256"], "retrieved_on": row["retrieved_on"]}


def verify_rejection(profile, manifest, official_record):
    identifier = profile["vulnerability"]["id"]
    source = official_rejection_source(manifest, identifier, profile["components"][0]["name"])
    require(profile["rejection"] == rejection_evidence(source) and sha(official_record) == source["sha256"],
            "Official CVE record does not match the profile evidence")
    metadata = strict_json(official_record)["cveMetadata"]
    require(metadata["cveId"] == identifier and metadata["state"] == "REJECTED",
            "Official CVE record does not reject this identifier")


def rejection_report(profile, profile_bytes, manifest_bytes):
    return {
        "subject": {"path": "drafts/profile.json", "sha256": sha(profile_bytes),
                    **{key: profile[key] for key in ("profile_id", "revision", "schema_version", "catalog_version")}},
        "decision_owner": DECISION_OWNER,
        "source_package_sha256": sha(manifest_bytes),
        "rejection": profile["rejection"],
        "gates": {"recommendation": "eligible_complete", "scenarios": []},
    }
