"""Resolve exact, explicitly supported profile schema/catalog pairs.

The flat legacy files are pinned by evidence packages. Future contracts get
their own paths and are not enabled merely because a version was proposed.
Loaded dictionaries are cached per pair and must be treated as read-only.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import json
from pathlib import Path
from types import MappingProxyType

from jsonschema import Draft202012Validator


ROOT = Path(__file__).resolve().parent / "schemas"


@dataclass(frozen=True)
class ProfileResources:
    schema_path: Path
    catalog_path: Path


RESOURCE_PAIRS = MappingProxyType({
    ("0.1.1", "0.1.1"): ProfileResources(ROOT / "profile-0.1.1.schema.json", ROOT / "catalog.json"),
    ("0.1.2", "0.1.1"): ProfileResources(ROOT / "profile.schema.json", ROOT / "catalog.json"),
    ("0.2.0", "0.2.0"): ProfileResources(
        ROOT / "profiles/0.2.0/profile.schema.json",
        ROOT / "catalogs/0.2.0/catalog.json",
    ),
    ("0.3.0", "0.3.0"): ProfileResources(
        ROOT / "profiles/0.3.0/profile.schema.json",
        ROOT / "catalogs/0.3.0/catalog.json",
    ),
    ("0.4.0", "0.3.0"): ProfileResources(
        ROOT / "profiles/0.4.0/profile.schema.json",
        ROOT / "catalogs/0.3.0/catalog.json",
    ),
    ("0.4.1", "0.3.1"): ProfileResources(
        ROOT / "profiles/0.4.1/profile.schema.json",
        ROOT / "catalogs/0.3.1/catalog.json",
    ),
    ("0.4.2", "0.3.2"): ProfileResources(
        ROOT / "profiles/0.4.2/profile.schema.json",
        ROOT / "catalogs/0.3.2/catalog.json",
    ),
    ("0.4.3", "0.3.3"): ProfileResources(
        ROOT / "profiles/0.4.3/profile.schema.json",
        ROOT / "catalogs/0.3.3/catalog.json",
    ),
    ("0.4.4", "0.3.4"): ProfileResources(
        ROOT / "profiles/0.4.4/profile.schema.json",
        ROOT / "catalogs/0.3.4/catalog.json",
    ),
    ("0.4.5", "0.3.4"): ProfileResources(
        ROOT / "profiles/0.4.5/profile.schema.json",
        ROOT / "catalogs/0.3.4/catalog.json",
    ),
    ("0.4.6", "0.3.5"): ProfileResources(
        ROOT / "profiles/0.4.6/profile.schema.json",
        ROOT / "catalogs/0.3.5/catalog.json",
    ),
    ("0.4.7", "0.3.6"): ProfileResources(
        ROOT / "profiles/0.4.7/profile.schema.json",
        ROOT / "catalogs/0.3.6/catalog.json",
    ),
    ("0.4.8", "0.3.7"): ProfileResources(
        ROOT / "profiles/0.4.8/profile.schema.json",
        ROOT / "catalogs/0.3.7/catalog.json",
    ),
    ("0.4.9", "0.3.8"): ProfileResources(
        ROOT / "profiles/0.4.9/profile.schema.json",
        ROOT / "catalogs/0.3.8/catalog.json",
    ),
    ("0.4.10", "0.3.9"): ProfileResources(
        ROOT / "profiles/0.4.10/profile.schema.json",
        ROOT / "catalogs/0.3.9/catalog.json",
    ),
    ("0.4.11", "0.3.10"): ProfileResources(
        ROOT / "profiles/0.4.11/profile.schema.json",
        ROOT / "catalogs/0.3.10/catalog.json",
    ),
    ("0.4.12", "0.3.11"): ProfileResources(
        ROOT / "profiles/0.4.12/profile.schema.json",
        ROOT / "catalogs/0.3.11/catalog.json",
    ),
    ("0.4.13", "0.3.12"): ProfileResources(
        ROOT / "profiles/0.4.13/profile.schema.json",
        ROOT / "catalogs/0.3.12/catalog.json",
    ),
    ("0.4.14", "0.3.13"): ProfileResources(
        ROOT / "profiles/0.4.14/profile.schema.json",
        ROOT / "catalogs/0.3.13/catalog.json",
    ),
    ("0.4.15", "0.3.14"): ProfileResources(
        ROOT / "profiles/0.4.15/profile.schema.json",
        ROOT / "catalogs/0.3.14/catalog.json",
    ),
    ("0.4.16", "0.3.15"): ProfileResources(
        ROOT / "profiles/0.4.16/profile.schema.json",
        ROOT / "catalogs/0.3.15/catalog.json",
    ),
    ("0.4.17", "0.3.16"): ProfileResources(
        ROOT / "profiles/0.4.17/profile.schema.json",
        ROOT / "catalogs/0.3.16/catalog.json",
    ),
    ("0.4.19", "0.3.16"): ProfileResources(
        ROOT / "profiles/0.4.19/profile.schema.json",
        ROOT / "catalogs/0.3.16/catalog.json",
    ),
    ("0.4.20", "0.3.17"): ProfileResources(
        ROOT / "profiles/0.4.20/profile.schema.json",
        ROOT / "catalogs/0.3.17/catalog.json",
    ),
    ("0.4.21", "0.3.18"): ProfileResources(
        ROOT / "profiles/0.4.21/profile.schema.json",
        ROOT / "catalogs/0.3.18/catalog.json",
    ),
    ("0.4.22", "0.3.19"): ProfileResources(
        ROOT / "profiles/0.4.22/profile.schema.json",
        ROOT / "catalogs/0.3.19/catalog.json",
    ),
    ("0.4.23", "0.3.20"): ProfileResources(
        ROOT / "profiles/0.4.23/profile.schema.json",
        ROOT / "catalogs/0.3.20/catalog.json",
    ),
    ("0.4.24", "0.3.21"): ProfileResources(
        ROOT / "profiles/0.4.24/profile.schema.json",
        ROOT / "catalogs/0.3.21/catalog.json",
    ),
    ("0.4.25", "0.3.21"): ProfileResources(
        ROOT / "profiles/0.4.25/profile.schema.json",
        ROOT / "catalogs/0.3.21/catalog.json",
    ),
})


class UnsupportedResourcePair(ValueError):
    """No active contract exists for the exact requested pair."""


def resolve_resources(schema_version: str, catalog_version: str) -> ProfileResources:
    if isinstance(schema_version, str) and isinstance(catalog_version, str):
        pair = schema_version, catalog_version
        if pair in RESOURCE_PAIRS:
            return RESOURCE_PAIRS[pair]
    supported = ", ".join(f"{schema}/{catalog}" for schema, catalog in RESOURCE_PAIRS)
    raise UnsupportedResourcePair(
        f"Unsupported profile resource pair ({schema_version!r}, {catalog_version!r}); "
        f"supported schema/catalog pairs: {supported}")


@lru_cache(maxsize=None)
def _load_resources(schema_version: str, catalog_version: str) -> tuple[dict, dict]:
    paths = resolve_resources(schema_version, catalog_version)
    schema = json.loads(paths.schema_path.read_text(encoding="utf-8"))
    catalog = json.loads(paths.catalog_path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    if (not isinstance(schema, dict) or
            schema.get("properties", {}).get("schema_version", {}).get("const") != schema_version):
        raise ValueError(f"Profile schema version mismatch in {paths.schema_path}")
    if not isinstance(catalog, dict) or catalog.get("version") != catalog_version:
        raise ValueError(f"Profile catalog version mismatch in {paths.catalog_path}")
    if "domain_properties" in catalog:
        from .domain_predicates import check_domain_catalog
        check_domain_catalog(catalog)
    return schema, catalog


def load_resources(schema_version: str, catalog_version: str) -> tuple[dict, dict]:
    # Resolve before looking in the cache: malformed versions never become
    # unhashable cache keys, and an unregistered pair cannot reuse cached data.
    resolve_resources(schema_version, catalog_version)
    return _load_resources(schema_version, catalog_version)
