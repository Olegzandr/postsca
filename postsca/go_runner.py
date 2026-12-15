"""Run the pinned Go fact collector, with explicit build configuration."""

import hashlib
import json
import os
from functools import cached_property
from pathlib import Path
import shutil
import subprocess

from .decision_json import dump_request


HELPER = Path(__file__).resolve().parent / "go_analyzer"


class GoError(ValueError):
    pass


class GoCheckError(GoError):
    """A schema-valid, correlated ERROR response from the open helper."""
    def __init__(self, response):
        super().__init__(f"{response['request_id']}: {response['basis']['code']}: {response['basis']['reason']}")
        self.response = response


def json_stream(text):
    decoder = json.JSONDecoder()
    offset = 0
    result = []
    while offset < len(text):
        while offset < len(text) and text[offset].isspace():
            offset += 1
        if offset == len(text):
            break
        obj, offset = decoder.raw_decode(text, offset)
        result.append(obj)
    return result


class GoRunner:
    def __init__(self, project, *, go="go", cache=".postsca-cache", goos=None,
                 goarch=None, tags=(), package="."):
        self.project = Path(project).resolve()
        if not (self.project / "go.mod").is_file():
            raise GoError(f"A single Go module with go.mod is required: {self.project}")
        if not (package == "." or package.startswith("./")) or ".." in Path(package).parts:
            raise GoError("--package must name one package inside --project (. or ./cmd/server)")
        self.package = package
        self.tags = list(tags)
        executable = shutil.which(str(go))
        if executable is None:
            raise GoError(f"Go executable not found: {go}; install Go >=1.26 or supply --go")
        self.go = str(Path(executable).resolve())
        self.cache = Path(cache).resolve()
        self.commands = []
        self.env = os.environ.copy()
        for key, subdir in (("GOMODCACHE", "mod"), ("GOPATH", "gopath"),
                            ("GOCACHE", "build"), ("GOTMPDIR", "tmp")):
            directory = self.cache / subdir
            directory.mkdir(parents=True, exist_ok=True)
            self.env[key] = str(directory)
        self.env.update({"GOWORK": "off", "GOTOOLCHAIN": "local", "CGO_ENABLED": "0",
                         "GOFLAGS": "-mod=readonly", "GOENV": "off", "GOPACKAGESDRIVER": "off"})
        self.env["PATH"] = str(Path(self.go).parent) + os.pathsep + self.env.get("PATH", "")
        # Inherited target settings must not cross-compile the executable helper.
        for name in ("GOOS", "GOARCH", "GOROOT"):
            self.env.pop(name, None)
        host = json.loads(self.run([self.go, "env", "-json", "GOHOSTOS", "GOHOSTARCH", "GOVERSION"], self.project))
        self.host = host
        self.target_env = {**self.env, "GOOS": goos or host["GOHOSTOS"],
                           "GOARCH": goarch or host["GOHOSTARCH"]}
        self.config = json.loads(self.run(
            [self.go, "env", "-json", "GOVERSION", "GOOS", "GOARCH", "CGO_ENABLED",
             "GOWORK", "GOFLAGS", "GOMOD", "GOTOOLCHAIN", "GOEXPERIMENT",
             "GOAMD64", "GO386", "GOARM", "GOARM64"], self.project, env=self.target_env))
        self.config.update({"package": package, "tags": self.tags, "tests": False,
                            "workspace_mode": "single_module", "dependency_mode": "readonly_modules"})
        self.modules = self._list_modules()
        self.binary = None

    def _list_modules(self):
        return json_stream(self.run([self.go, "list", "-m", "-json", "all"],
                                    self.project, env=self.target_env))

    def refresh_downloaded_modules(self, loaded):
        """Recover missing module directories after packages.Load fills a cold cache."""
        def identity(m):
            return (m["Path"], m.get("Version"))

        directories = {identity(m): m["Dir"] for m in loaded
                       if m.get("Dir") and not m.get("Main") and not m.get("Replace")}
        pending = [m for m in self.modules if not m.get("Dir") and identity(m) in directories
                   and not m.get("Main") and not m.get("Replace")]
        if not pending:
            return
        # A typed package path alone is insufficient. Require go list to confirm
        # the same directory without changing the selected release or its hashes.
        refreshed = self._list_modules()
        for module in pending:
            matches = [m for m in refreshed if identity(m) == identity(module)]
            if len(matches) != 1:
                continue
            current = matches[0]
            if (not current.get("Main") and not current.get("Replace")
                    and current.get("Dir") == directories[identity(module)]
                    and all(current.get(k) == module.get(k) for k in ("Sum", "GoModSum", "GoMod"))):
                module["Dir"] = current["Dir"]

    def run(self, command, cwd, *, env=None, input_text=None, timeout=180, allowed_exit_codes=(0,)):
        record = {"command": [str(part) for part in command], "cwd": Path(cwd).as_posix()}
        self.commands.append(record)
        try:
            result = subprocess.run(command, cwd=cwd, env=env or self.env,
                                    input=input_text, capture_output=True, encoding="utf-8",
                                    errors="replace", timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            record.update(exit_code=None, error=str(exc))
            raise GoError(f"Go command could not complete: {exc}") from exc
        record.update(exit_code=result.returncode, stderr=result.stderr.strip())
        if result.returncode not in allowed_exit_codes:
            # The helper may provide structured errors instead of stderr.
            raise GoError(f"Go command failed ({result.returncode}): " +
                          (result.stderr.strip() or result.stdout.strip())[:6000])
        return result.stdout

    def build_helper(self):
        sources = sorted(p for p in HELPER.rglob("*") if p.is_file() and
                         ((p.suffix == ".go" and not p.name.endswith("_test.go")) or p.suffix == ".json" or
                          p.name in ("go.mod", "go.sum")))
        digest = hashlib.sha256()
        for path in sources:
            digest.update(path.relative_to(HELPER).as_posix().encode())
            digest.update(path.read_bytes())
        digest.update(json.dumps(self.host, sort_keys=True).encode())
        identity = digest.hexdigest()
        binary = self.cache / "bin" / (identity + (".exe" if os.name == "nt" else ""))
        binary.parent.mkdir(parents=True, exist_ok=True)
        # go build uses its own verified cache; always invoke it so the command log
        # and generated report are independent of whether our binary already exists.
        self.run([self.go, "build", "-buildvcs=false", "-trimpath", "-o", str(binary), "."], HELPER)
        self.binary = binary
        return {"name": "postsca-go-facts", "source_sha256": identity,
                "go_version": self.host.get("GOVERSION"), "x_tools": "v0.52.0"}

    @cached_property
    def repository_settings(self):
        from .repository_settings import RepositorySettings
        return RepositorySettings(self.project, self.cache)

    def collect(self, module, symbol, argument_index, *, configurations=(), class_query=None):
        if self.binary is None:
            raise GoError("Go helper has not been built")
        request = {"directory": str(self.project), "package": self.package,
                   "tags": self.tags, "module": module, "symbol": symbol,
                   "argument_index": argument_index, "configurations": list(configurations)}
        if class_query is not None:
            request["class_query"] = class_query
        return json.loads(self.run([str(self.binary)], self.project, env=self.target_env,
                                   input_text=json.dumps(request)))

    def _wire_request(self, request):
        """Validate a v2 request and make its caller-relative project path absolute."""
        from .wire_protocol import read_request, validate_request
        from .analysis_protocol import ProtocolError
        if isinstance(request, (str, bytes)):
            request = read_request(request)
        validate_request(request)
        ref = request["project_ref"]
        directory = Path(ref["directory"]).resolve()
        if (directory != self.project or ref["package"] != self.package
                or ref["tags"] != self.tags):
            raise ProtocolError("Request project_ref differs from the runner configuration")
        # Go runs in the target project. Resolve the caller-relative directory before crossing that boundary.
        return {**request, "project_ref": {**ref, "directory": str(directory)}}

    def check_request(self, request):
        """Run a version 2 condition or joint query and verify its correlation."""
        from .wire_protocol import ROOT, validate_response
        from .analysis_protocol import ProtocolError
        wire_request = self._wire_request(request)
        if self.binary is None:
            raise GoError("Go helper has not been built")
        raw = self.run([str(self.binary), "--check", str(ROOT)], self.project,
                       env=self.target_env, input_text=dump_request(wire_request), allowed_exit_codes=(0, 2))
        try:
            response = json.loads(raw)
        except ValueError as exc:
            raise ProtocolError(f"Invalid Go response JSON: {exc}") from exc
        validate_response(response, wire_request)
        if (response["status"] == "ERROR") != (self.commands[-1]["exit_code"] == 2):
            raise ProtocolError("Go exit code contradicts the response")
        return response

    def open_session(self):
        """Open one context-managed helper for this project's fixed build configuration."""
        from .go_session import open_session
        return open_session(self)

    def inventory(self):
        """Type-check the build independently of any supported scenario selectors."""
        request = {"directory": str(self.project), "package": self.package,
                   "tags": self.tags, "inventory": True}
        return json.loads(self.run([str(self.binary)], self.project, env=self.target_env,
                                   input_text=json.dumps(request)))

    @cached_property
    def build_package_graph(self):
        """List the selected roots and their transitive imports once, without tests."""
        fields = "ImportPath,Module,Standard,DepOnly,Incomplete,Error,DepsErrors"
        command = [self.go, "list", "-deps", "-json=" + fields]
        if self.tags:
            command.append("-tags=" + ",".join(self.tags))
        command.append(self.package)
        result = {"command_ref": f"/analysis/commands/{len(self.commands)}", "roots": set(), "packages": {}}
        try:
            rows = json_stream(self.run(command, self.project, env=self.target_env))
            for pkg in rows:
                path = pkg["ImportPath"]
                if not path or any(pkg.get(field) for field in ("Incomplete", "Error", "DepsErrors")):
                    raise ValueError(f"Incomplete package metadata for {path!r}")
                if path in result["packages"]:
                    raise ValueError(f"Ambiguous import path {path!r}")
                result["packages"][path] = "stdlib" if pkg.get("Standard") else pkg["Module"]["Path"]
                if not pkg.get("DepOnly"):
                    result["roots"].add(path)
            if not result["roots"]:
                raise ValueError("No root package matched the selected build")
        except (ValueError, KeyError, TypeError) as exc:
            result["error"] = str(exc)
        return result

    def check_operation(self, profile, scenario_id, condition_id, *, request_id):
        """Observe one profile-selected operation through protocol 1.0.0.

        This fact alone neither establishes profile support nor evaluates the
        scenario formula. Existing multi-condition collectors stay separate.
        """
        from .analysis_protocol import (PROTOCOL_VERSION, ProtocolError, UnsupportedOperation,
                                        matching_capabilities, operation_request,
                                        unsupported_response, validate_response)

        try:
            request = operation_request(profile, scenario_id, condition_id, request_id=request_id,
                project_ref={"directory": str(self.project), "package": self.package, "tags": self.tags})
        except UnsupportedOperation as exc:
            # A valid profile can express more than the current wire/executors.
            # Do not fabricate a symbol request or confuse invalid input with
            # a genuinely unsupported selector. The common validator decides
            # whether the profile representation is well formed.
            from .profile_validation import validate_profile
            errors = validate_profile(profile)
            if errors:
                raise ProtocolError("Invalid profile: " + json.dumps(errors, ensure_ascii=False)) from exc
            response = {"protocol_version": PROTOCOL_VERSION, "request_id": request_id,
                        "status": "UNKNOWN", "basis": {"code": "unsupported",
                        "reason": str(exc), "evidence": []}}
            validate_response(response, {"protocol_version": PROTOCOL_VERSION, "request_id": request_id})
            return response
        if self.binary is None:
            raise GoError("Go helper has not been built")
        available = self.capabilities(request_id=request_id + ":capabilities")
        matches = matching_capabilities(request, available["capabilities"])
        if not matches:
            response = unsupported_response(request)
            validate_response(response, request)
            return response
        handler_ids = {capability["handler_id"] for capability in matches}
        if len(handler_ids) != 1:
            raise ProtocolError("Ambiguous capabilities: multiple registered handlers match this condition")
        raw = self.run([str(self.binary), "--operation"], self.project, env=self.target_env,
                      input_text=json.dumps(request, ensure_ascii=False), allowed_exit_codes=(0, 2))
        self.commands[-1]["selected_handler"] = next(iter(handler_ids))
        try:
            response = json.loads(raw)
        except (ValueError, TypeError) as exc:
            raise ProtocolError(f"Go helper returned invalid JSON: {exc}") from exc
        validate_response(response, request)
        if (response["status"] == "ERROR") != (self.commands[-1]["exit_code"] == 2):
            raise ProtocolError("Go helper exit code contradicts the response status")
        return response

    def capabilities(self, *, request_id="capabilities"):
        """Discover the running helper's registered checks without a catalog fallback.

        Query on each selection: capabilities are not cached independently of
        the executable that will process the condition.
        """
        from .analysis_protocol import (ProtocolError, capabilities_request,
                                        validate_capabilities_response)

        request = capabilities_request(request_id)
        if self.binary is None:
            raise GoError("Go helper has not been built")
        raw = self.run([str(self.binary), "--capabilities"], self.project, env=self.target_env,
                      input_text=json.dumps(request, ensure_ascii=False), allowed_exit_codes=(0, 2))
        try:
            response = json.loads(raw)
        except (ValueError, TypeError) as exc:
            raise ProtocolError(f"Go helper returned invalid capabilities JSON: {exc}") from exc
        validate_capabilities_response(response, request)
        if (response["status"] == "ERROR") != (self.commands[-1]["exit_code"] == 2):
            raise ProtocolError("Go helper exit code contradicts the capabilities status")
        if response["status"] == "ERROR":
            raise GoError("Go capability discovery failed: " + json.dumps(response["diagnostics"], ensure_ascii=False))
        return response

    def verify_modules(self):
        return self.run([self.go, "mod", "verify"], self.project, env=self.target_env).strip()
