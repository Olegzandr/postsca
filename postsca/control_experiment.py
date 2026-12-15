"""Read finite, operator-supplied CI trials; analyzing never executes the tested application."""
import hashlib
import json
from pathlib import Path
import re
import tempfile

from .external_inputs import ObservationFileError
from .operation_trace import covered_binary


HASH = re.compile(r"[a-f0-9]{64}")
DESIGN = {"actor", "authority", "source_domain", "target_domain", "complete", "isolated"}
SIGNATURE = DESIGN | {"version", "source", "run_id", "target_id", "snapshot_id", "build_id", "fixed_controls_id", "provenance"}
ROW = {"trial_id", "run_id", "fixed_controls_id", "source", "source_index", "target", "argument_index",
       "source_site", "target_site", "value_in", "value_out", "design"}


def parse(text):
    def object_pairs(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"Duplicate experiment field: {key}")
            obj[key] = value
        return obj
    return json.loads(text, object_pairs_hook=object_pairs)


def require(test, what):
    if not test:
        raise ValueError("Invalid control experiment: " + what)


def shape(obj, keys, where):
    require(isinstance(obj, dict) and set(obj) == keys, where + " fields")


def digest(s):
    return isinstance(s, str) and HASH.fullmatch(s) is not None


def name(s):
    return isinstance(s, str) and bool(s.strip())


def symbol(obj, where):
    shape(obj, {"module", "package", "symbol"}, where)
    require(all(name(v) for v in obj.values()), where)


def validate_doc(doc):
    shape(doc, SIGNATURE, "document")
    require(doc["version"] == "1", "version")
    require(all(name(doc[k]) for k in ("run_id", "target_id", "fixed_controls_id")), "run or target")
    for k in ("snapshot_id", "build_id"):
        require(name(doc[k]) and doc[k].startswith("sha256:") and digest(doc[k][7:]), k)
    symbol(doc["source"], "source")
    require(doc["actor"] == "actor.untrusted" and doc["authority"] in ("unknown", "writable"), "actor / authority")
    require(all(type(doc[k]) is bool for k in ("complete", "isolated")), "experimental controls")
    for k in ("source_domain", "target_domain"):
        values = doc[k]
        require(isinstance(values, list) and values and all(digest(v) for v in values) and len(set(values)) == len(values), k)
    proof = doc["provenance"]
    shape(proof, {"source", "locator"}, "provenance")
    require(proof["source"] == "postsca.local-control-trials/v1" and name(proof["locator"]) and
            proof["locator"].startswith("sha256:") and digest(proof["locator"][7:]), "provenance")


def validate_rows(doc, raw):
    ids = set()
    design = {k: doc[k] for k in DESIGN}
    for i, line in enumerate(raw.splitlines()):
        row = parse(line)
        where = f"trial line {i + 1}"
        shape(row, ROW, where)
        require(name(row["trial_id"]) and row["trial_id"] not in ids, where + " duplicate/missing trial_id")
        ids.add(row["trial_id"])
        shape(row["design"], DESIGN, where + " design")
        require(all(type(row["design"][k]) is type(design[k]) and row["design"][k] == design[k] for k in DESIGN), where + " design")
        require(all(row[k] == doc[k] for k in ("run_id", "fixed_controls_id", "source")), where + " run/source/controls")
        require(type(row["source_index"]) is int and row["source_index"] == 0 and
                type(row["argument_index"]) is int and row["argument_index"] >= 0, where + " result/argument index")
        symbol(row["target"], where + " target")
        for k in ("source_site", "target_site"):
            site = row[k]
            shape(site, {"package", "file", "line"}, where + " " + k)
            require(name(site["package"]) and name(site["file"]) and site["file"].endswith(".go") and
                    "/" not in site["file"] and "\\" not in site["file"] and
                    type(site["line"]) is int and site["line"] > 0, where + " " + k)
        require(digest(row["value_in"]) and row["value_in"] in doc["source_domain"] and digest(row["value_out"]), where + " value hashes")
    return len(ids)


def load_experiment(path, runner):
    path = Path(path)
    data = path.read_bytes()
    text = data.decode("utf-8")
    doc = parse(text)
    validate_doc(doc)
    raw_digest = doc["provenance"]["locator"][7:]
    raw_path = path.with_name(raw_digest + ".jsonl")
    try:
        raw = raw_path.read_bytes()
        require(hashlib.sha256(raw).hexdigest() == raw_digest, "raw JSONL SHA-256 differs from provenance")
        rows = raw.decode("utf-8")
        n = validate_rows(doc, rows)
    except (OSError, ValueError) as exc:
        raise ObservationFileError(raw_path, exc) from exc
    with tempfile.TemporaryDirectory(dir=runner.env["GOTMPDIR"]) as tmp:
        expected = covered_binary(runner, Path(tmp) / "control.exe")
    runner.control_context = {"json_utf8": text, "trials_utf8": rows, "binary_sha256": expected}
    runner.control_info = {"path": path.as_posix(), "sha256": hashlib.sha256(data).hexdigest(), "raw_sha256": raw_digest,
                           "raw_path": raw_path.as_posix(),
                           "expected_build_id": expected, "trial_rows": n,
                           **{k: doc[k] for k in ("run_id", "target_id", "snapshot_id", "build_id", "source",
                               "fixed_controls_id", "actor", "authority", "source_domain", "target_domain", "complete", "isolated")}}
    return dict(runner.control_info)
