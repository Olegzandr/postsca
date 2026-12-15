"""Hash-checked offline replay of archived profile generation and review.

The runner transports bytes; JSON/schema and admission checks belong to the
pipeline. A replay is never represented as a new model call.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import time
from typing import Any


class RunnerError(RuntimeError):
    """A failed attempt whose available evidence has been saved."""


@dataclass
class RunnerResult:
    text: str
    metadata: dict[str, Any]
    artifacts: dict[str, bytes] = field(default_factory=dict)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json_bytes(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=True, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _local(root: Path, relative: str) -> Path:
    """Only ordinary, portable, relative files; do not follow model symlinks."""
    if not isinstance(relative, str) or "\\" in relative or ":" in relative:
        raise RunnerError("Artifact path must be a portable relative path")
    parts = PurePosixPath(relative)
    if parts.is_absolute() or not parts.parts or any(p in (".", "..") for p in parts.parts):
        raise RunnerError("Artifact path must remain inside its context")
    candidate = root.joinpath(*parts.parts)
    try:
        current = root
        for part in parts.parts:
            current = current / part
            if current.is_symlink():
                raise RunnerError("Artifact symlinks are not accepted")
        candidate.resolve().relative_to(root.resolve())
    except (ValueError, OSError, RuntimeError) as exc:
        raise RunnerError("Artifact path cannot be resolved inside its context") from exc
    return candidate


def _secrets() -> tuple[str, ...]:
    return tuple(value for name, value in os.environ.items()
                 if value and name.endswith(("_KEY", "_TOKEN", "_SECRET", "_PASSWORD")))


def _redact(data: bytes, secrets: tuple[str, ...]) -> bytes:
    for value in secrets:
        data = data.replace(value.encode("utf-8"), b"[REDACTED]")
    return data


def _begin(stage: str, prompt: str, schema: dict | None, output_dir: Path,
           mode: str) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    if any(output_dir.iterdir()):
        raise RunnerError("Runner output directory must be empty")
    prompt_bytes = prompt.encode("utf-8")
    if _redact(prompt_bytes, _secrets()) != prompt_bytes:
        raise RunnerError("Provider credentials must not occur in the prompt")
    (output_dir / "request.txt").write_bytes(prompt_bytes)
    metadata: dict[str, Any] = {
        "stage": stage, "mode": mode, "model_call_performed": False,
        "request_sha256": _sha(prompt_bytes), "status": "running",
        "request": "request.txt", "response": "response.txt", "artifacts": [],
    }
    if schema is not None:
        schema_bytes = _json_bytes(schema)
        (output_dir / "output-schema.json").write_bytes(schema_bytes)
        metadata["output_schema_sha256"] = _sha(schema_bytes)
    return metadata


def _finish(output_dir: Path, metadata: dict[str, Any], started: float) -> None:
    metadata["duration_seconds"] = round(time.monotonic() - started, 3)
    (output_dir / "metadata.json").write_bytes(_json_bytes(metadata))


def _save_artifacts(output_dir: Path, artifacts: dict[str, bytes],
                    metadata: dict[str, Any]) -> None:
    for relative, data in artifacts.items():
        destination = _local(output_dir / "artifacts", relative)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        metadata["artifacts"].append({"path": relative,
                                      "saved_path": "artifacts/" + relative,
                                      "sha256": _sha(data)})


class ReplayRunner:
    """Transport saved bytes, checking every manifest hash before returning."""

    def __init__(self, recording_dir: Path):
        self.recording_dir = Path(recording_dir).resolve()

    def run(self, stage: str, prompt: str, schema: dict | None, output_dir: Path,
            context_dir: Path, *, artifact_paths: tuple[str, ...] = ()) -> RunnerResult:
        del context_dir  # Replay never modifies or executes the input context.
        output_dir = Path(output_dir).resolve()
        started = time.monotonic()
        metadata = _begin(stage, prompt, schema, output_dir, "replay")
        try:
            raw_manifest = (self.recording_dir / "manifest.json").read_bytes()
            manifest = json.loads(raw_manifest)
            if manifest.get("format_version") != 1:
                raise RunnerError("Unsupported replay manifest version")
            metadata["recording_manifest_sha256"] = _sha(raw_manifest)
            metadata["recording_origin"] = manifest.get("origin")
            entry = manifest["stages"][stage]

            def read_checked(relative: str, expected: str) -> bytes:
                data = _local(self.recording_dir, relative).read_bytes()
                if _sha(data) != expected:
                    raise RunnerError("Replay SHA-256 mismatch: " + relative)
                if _redact(data, _secrets()) != data:
                    raise RunnerError("Credential detected in replay recording")
                return data

            response = read_checked(entry["path"], entry["sha256"])
            artifacts = {}
            for item in entry.get("artifacts", []):
                relative = item["path"]
                _local(output_dir / "artifacts", relative)
                if relative in artifacts:
                    raise RunnerError("Duplicate replay artifact: " + relative)
                artifacts[relative] = read_checked(item["file"], item["sha256"])
            if set(artifacts) != set(artifact_paths):
                raise RunnerError("Replay artifact set differs from requested outputs")
            (output_dir / "response.txt").write_bytes(response)
            _save_artifacts(output_dir, artifacts, metadata)
            metadata.update({"status": "completed", "recorded_model": entry.get("model"),
                             "response_sha256": _sha(response), "recording_response": entry["path"]})
            return RunnerResult(response.decode("utf-8"), metadata, artifacts)
        except (RunnerError, OSError, ValueError, TypeError, KeyError) as exc:
            message = _redact(str(exc).encode("utf-8", "replace"), _secrets()).decode("utf-8")
            metadata.update({"status": "failed", "error": message})
            raise RunnerError(message) from exc
        finally:
            _finish(output_dir, metadata, started)
