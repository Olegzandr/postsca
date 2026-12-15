"""Attach explicit target configuration observations to a selected, reproducible Go build."""
import hashlib
from pathlib import Path
import tempfile

from .decision_json import dump_request, load_exact_document
from .external_inputs import IDENTITY, ObservationFileError, validate_context


class ContextInputError(ObservationFileError):
    def __init__(self, path, reason, digest, pointer=""):
        super().__init__(path, str(reason).encode("utf-8", "backslashreplace").decode())
        self.sha256 = digest
        self.pointer = pointer


def build_target_binary(runner, output):
    """Return the hash of the target executable produced by this uninstrumented recipe."""
    cmd = [runner.go, "build", "-trimpath", "-buildvcs=false"]
    if runner.tags:
        cmd += ["-tags", ",".join(runner.tags)]
    runner.run([*cmd, "-o", str(output), runner.package], runner.project, env=runner.target_env)
    return "sha256:" + hashlib.sha256(Path(output).read_bytes()).hexdigest()


def _identity_envelope(runner, configuration_id):
    if not isinstance(configuration_id, str) or not configuration_id.strip():
        raise ValueError("configuration_id must identify the selected target configuration")
    with tempfile.TemporaryDirectory(dir=runner.env["GOTMPDIR"]) as tmp:
        build = build_target_binary(runner, Path(tmp) / "target.exe")
    return {"binary_sha256": build, "configuration_id": configuration_id}


def context_identity(runner, configuration_id="default"):
    """For a recorder: compute identifiers without trusting any supplied observation."""
    envelope = _identity_envelope(runner, configuration_id)
    if runner.binary is None:
        runner.build_helper()
    previous = getattr(runner, "context_envelope", None)
    runner.context_envelope = envelope
    try:
        with runner.open_session() as session:
            return dict(session.context_identity)
    finally:
        runner.context_envelope = previous


def _check_unicode(value):
    # JSON escapes can encode lone surrogates; Go would silently replace those
    # characters and could then correlate a different target or record.
    if isinstance(value, str):
        value.encode("utf-8")
    elif isinstance(value, dict):
        for key, member in value.items():
            _check_unicode(key)
            _check_unicode(member)
    elif isinstance(value, list):
        for member in value:
            _check_unicode(member)


def _read_context(path):
    path = Path(path)
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    try:
        text = raw.decode("utf-8")
        doc = load_exact_document(text.removeprefix("\ufeff"))
        _check_unicode(doc)
        errors = validate_context(doc)
    except (ValueError, RecursionError) as exc:
        raise ContextInputError(path, str(exc), digest) from exc
    if errors:
        problem = errors[0]
        raise ContextInputError(path, problem["message"], digest, problem["pointer"])
    info = {"path": path.as_posix(), "sha256": digest, **{k: doc[k] for k in IDENTITY}, "values": []}
    for i, row in enumerate(doc["values"]):
        proof = row["provenance"]
        info["values"].append({"id": row["id"], "root": row["root"], "path": row["path"],
                               "value_json": dump_request(row["value"]), "provenance": proof,
                               "eligible": proof["origin"] == "target" or "target_link" in proof,
                               "pointer": f"/values/{i}"})
    return text, info


def load_source_review(path, runner):
    _, info = _read_context(path)
    if not getattr(runner, "context_envelope", None):
        runner.context_envelope = _identity_envelope(runner, runner.configuration_id)
    return info


def match_source_review(info, session):
    identity = getattr(session, "context_identity", None)
    if identity and all(info[k] == identity[k] for k in IDENTITY):
        session.source_review = info
        info["status"] = "matched"
    else:
        info["status"] = "identity_mismatch"


def load_target_context(path, runner):
    text, info = _read_context(path)
    try:
        envelope = _identity_envelope(runner, runner.configuration_id)
    except (ValueError, OSError) as exc:
        raise ContextInputError(path, f"Could not identify the selected target binary: {exc}", info["sha256"]) from exc
    runner.context_envelope = {**envelope, "json_utf8": text, "path": info["path"]}
    runner.context_info = info
    return dict(info)
