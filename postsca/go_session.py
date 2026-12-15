"""One JSON-lines Go helper process owns the typed snapshot until stdin closes."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import PurePosixPath, PureWindowsPath
import json
import re
import subprocess
import tempfile

from .idna_inputs import validate_host_input, validate_outbound_url_hosts

from .analysis_protocol import ProtocolError, validate_session_capabilities
from .decision_json import dump_request
from .external_inputs import IDENTITY, observation_diagnostic
from .go_runner import GoCheckError, GoError
from .wire_protocol import ROOT, VERSION, validate_response, _shape
from .class_protocol import shape_request
from .parser_class_protocol import parser_class_request, parser_model, validate_parser_class, validate_parser_receipts
from .http_joint_protocol import (CAPABILITY as HTTP_JOINT_CAPABILITY, EXTENSION as HTTP_JOINT_EXTENSION,
    remember_http_case, require_recorded_http_cases, validate_http_joint)
from .http_instances_protocol import (EXTENSION as INSTANCES_EXTENSION, QUERY as INSTANCES_QUERY,
    enumeration_request, remember_enumeration, require_instance, validate_instance_response)


class GoSession:
    def __init__(self, runner, process, reader, record):
        self.runner = runner
        self.process = process
        self.reader = reader
        self.record = record
        self.http_cases = {}
        self.instances = {}
        self.project_ref = {"directory": str(runner.project), "package": runner.package,
                            "tags": list(runner.tags)}

    def _exchange(self, message):
        try:
            self.process.stdin.write(dump_request(message).encode("utf-8") + b"\n")
            self.process.stdin.flush()
            # Pipes are not selectable on Windows. Killing the helper on timeout
            # unblocks this reader before the context releases the process handles.
            line = self.reader.submit(self.process.stdout.readline).result(timeout=180)
        except (OSError, TimeoutError) as exc:
            raise GoError(f"Go session communication failed: {exc}") from exc
        if not line:
            raise GoError("Go session closed stdout before returning a response")
        try:
            response = json.loads(line)
        except (ValueError, RecursionError) as exc:
            raise ProtocolError(f"Invalid Go session JSON: {exc}") from exc
        if not isinstance(response, dict):
            raise ProtocolError("Go session response must be a JSON object")
        return response

    def _open(self):
        message = {"protocol_version": VERSION, "query": "open", "project_ref": self.project_ref}
        message["evidence_extension"] = "recorded-checks/1"
        message["inventory_extension"] = "receiver-inventory/2"
        message["coverage_extension"] = "call-coverage/2"
        message["http_extension"] = "http-path/1"
        message["shape_extension"] = "shape/1"
        message["parser_extension"] = "parser-class/1"
        message["joint_extension"] = HTTP_JOINT_EXTENSION
        message["instances_extension"] = INSTANCES_EXTENSION
        message["domain_static_extension"] = "domain-static/1"
        cfg = getattr(self.runner, "config", {})
        message["build_parameters"] = {k: cfg[k] for k in ("GOOS", "GOARCH", "CGO_ENABLED", "tags") if k in cfg}
        if isinstance(cfg.get("GOVERSION"), str) and cfg["GOVERSION"]:
            message["build_parameters"]["GOVERSION"] = cfg["GOVERSION"]
        context = getattr(self.runner, "context_envelope", None)
        if isinstance(context, dict):
            message["target_context"] = context
        trace = getattr(self.runner, "trace_context", None)
        if isinstance(trace, dict):
            message["trace_context"] = trace
        control = getattr(self.runner, "control_context", None)
        if isinstance(control, dict):
            message["control_context"] = control
        self.observation_errors = dict(getattr(self.runner, "observation_errors", {}))
        if getattr(self.runner, "search_repository_settings", False):
            message["search_repository_settings"] = True
        if getattr(self.runner, "allow_partial_observations", False):
            message["allow_partial_observations"] = True
        reply = self._exchange(message)
        self.trace_identity = reply.get("trace_identity")
        self.trace_info = getattr(self.runner, "trace_info", None)
        self.control_identity = reply.get("control_identity")
        self.control_info = getattr(self.runner, "control_info", None)
        self.context_identity = reply.get("context_identity")
        self.context_info = getattr(self.runner, "context_info", None)
        if reply.get("protocol_version") != VERSION:
            raise ProtocolError("Go session protocol_version mismatch")
        if reply.get("status") == "ERROR":
            raise GoError("Could not open the typed Go snapshot: " + str(reply.get("basis")))
        rejected = reply.get("rejected_observations", {})
        if not isinstance(rejected, dict) or (rejected and not message.get("allow_partial_observations")):
            raise ProtocolError("Invalid rejected_observations from the Go session")
        for kind, error in rejected.items():
            info = {"trace": self.trace_info, "control_experiment": self.control_info, "context": self.context_info}.get(kind)
            if (not isinstance(info, dict) or not isinstance(error, dict) or set(error) != {"part", "reason"}
                    or error["part"] not in ("document", "raw")
                    or not isinstance(error["reason"], str) or not error["reason"].strip()):
                raise ProtocolError("Invalid Go diagnostic for an external observation")
            path = info.get("raw_path") if error["part"] == "raw" else info["path"]
            if not path:
                raise ProtocolError("Go rejected a raw sidecar that was never supplied")
            self.observation_errors[kind] = observation_diagnostic(kind, info["path"], path, error["reason"])
            if kind == "context":
                self.observation_errors[kind]["sha256"] = info["sha256"]
        if "trace" in self.observation_errors:
            self.trace_info = None
        if "control_experiment" in self.observation_errors:
            self.control_info = None
        if "context" in self.observation_errors:
            self.context_info = None
        elif isinstance(context, dict):
            identity = self.context_identity
            if (not isinstance(identity, dict) or set(identity) != set(IDENTITY)
                    or not all(isinstance(x, str) and x for x in identity.values())
                    or identity["build_id"] != context["binary_sha256"]
                    or identity["configuration_id"] != context["configuration_id"]
                    or self.context_info is not None and any(
                        identity[key] != self.context_info[key] for key in IDENTITY)):
                raise ProtocolError("Go session did not confirm the requested target context identity")
        snapshot = reply.get("snapshot_id")
        if (reply.get("status") != "OK" or not isinstance(snapshot, str) or not snapshot
                or type(reply.get("project_loads")) is not int or reply["project_loads"] != 1):
            raise ProtocolError("Invalid Go session open response (status, snapshot_id or project_loads)")
        self.extended_inventory = reply.get("inventory_extension") == message["inventory_extension"]
        validate_session_capabilities(reply.get("capabilities"), extended_inventory=self.extended_inventory)
        self.class_shapes = reply.get("shape_extension") == "shape/1"
        self.call_coverage = reply.get("coverage_extension") == message["coverage_extension"]
        self.executable_scope_supported = reply.get("executable_scope_extension") == "executable-scope/1"
        self.executable_operations_supported = reply.get("executable_operations_extension") == "executable-operations/1"
        self.parser_classes = reply.get("parser_extension") == "parser-class/1"
        self.parser_receipts = reply.get("parser_receipts", {})
        if self.parser_classes:
            _shape("parser-receipts", self.parser_receipts)
            model, digest = parser_model()
            if reply.get("parser_models") != {model["id"]: digest}:
                raise ProtocolError("Parser model manifest differs from the local registered model")
        if (any(c.get("handler_id") == "data_property.parser_class" for c in reply["capabilities"])
                and not self.parser_classes):
            raise ProtocolError("Missing acknowledgement for parser-class/1")
        if (any(c.get("interpretation") == "feasible" and c.get("handler_id") != "data_property.parser_class"
                for c in reply["capabilities"])
                and not self.class_shapes):
            raise ProtocolError("Missing acknowledgement for shape/1")
        if (any(c["handler_id"] == "data_control.http_argument" for c in reply["capabilities"])
                and reply.get("http_extension") != message["http_extension"]):
            raise ProtocolError("Missing acknowledgement for http-path/1")
        if (any(c["kind"] in ("sequence", "protection") for c in reply["capabilities"])
                and reply.get("evidence_extension") != message["evidence_extension"]):
            raise ProtocolError("Missing acknowledgement for recorded-checks/1")
        if (any(c["handler_id"] == "configuration.receiver_inventory" for c in reply["capabilities"])
                and reply.get("inventory_extension") != message["inventory_extension"]):
            raise ProtocolError("Missing acknowledgement for receiver-inventory/2")
        joint = reply.get("joint_capabilities", [])
        if (not isinstance(joint, list) or not all(isinstance(name, str) and name for name in joint)
                or len(set(joint)) != len(joint)):
            raise ProtocolError("Invalid Go session joint_capabilities")
        self.joint_capabilities = frozenset(joint)
        self.http_joint = reply.get("joint_extension") == HTTP_JOINT_EXTENSION
        self.http_instances = reply.get("instances_extension") == INSTANCES_EXTENSION
        self.domain_static = reply.get("domain_static_extension") == message["domain_static_extension"]
        if HTTP_JOINT_CAPABILITY in self.joint_capabilities and not self.http_joint:
            raise ProtocolError("Missing acknowledgement for http-joint/1")
        inventory = reply.get("inventory")
        if (not isinstance(inventory, dict) or inventory.get("run_status") != "OK"
                or not isinstance(inventory.get("modules"), list)
                or not all(isinstance(module, dict) and isinstance(module.get("Path"), str)
                           for module in inventory["modules"])):
            raise ProtocolError("Invalid Go session module inventory")
        if self.parser_classes:
            validate_parser_receipts(self.parser_receipts, inventory)
        scope = reply.get("operation_scope")
        fields = ("initial_packages", "outside_initial_packages", "opaque_initial_packages", "outside_executable_builds")
        if not isinstance(scope, dict) or not all(
                isinstance(scope.get(key), list) and all(isinstance(name, str) and name for name in scope[key])
                for key in fields):
            raise ProtocolError("Invalid Go session operation search scope")
        initial = set(scope["initial_packages"])
        if (not initial or initial.intersection(scope["outside_initial_packages"])
                or not initial.issuperset(scope["opaque_initial_packages"])
                or not initial.issuperset(scope["outside_executable_builds"])):
            raise ProtocolError("Inconsistent Go session operation search scope")
        self.operation_scope = {key: scope[key] for key in fields}
        self.operation_scope["covers_typed_build"] = not any(scope[key] for key in fields[1:])
        self.snapshot_id = snapshot
        self.capabilities = reply["capabilities"]
        self.inventory = inventory
        self.record["snapshot_id"] = snapshot

    def executable_scope(self):
        """Cache the ordinary ELF and no-inline control for this open snapshot."""
        if "executable_scope" not in self.record:
            req = {"query": "executable_scope", "request_id": "executable-scope",
                   "snapshot_id": self.snapshot_id, "protocol_version": VERSION}
            requested = getattr(self, "executable_operations", ()) if self.executable_operations_supported else ()
            if requested:
                req["operations"] = sorted(requested)
                self.record["executable_scope_request"] = req
            reply = self._exchange(req)
            if any(reply.get(k) != req[k] for k in ("request_id", "snapshot_id", "protocol_version")):
                raise ProtocolError("Executable scope belongs to a different request or snapshot")
            proof = reply.get("proof")
            if reply.get("status") == "OK":
                if (not isinstance(proof, dict) or not isinstance(proof.get("closed_packages"), dict)
                        or any(not isinstance(proof.get(k), str) or len(proof[k]) != 64
                               for k in ("elf_sha256", "no_inline_elf_sha256"))):
                    raise ProtocolError("Incomplete executable scope receipt")
                if "linked_module_inventory" in proof:
                    image = proof["linked_module_inventory"]
                    if (not isinstance(image, dict) or set(image) != {"root", "main", "modules"}
                            or not all(isinstance(image[k], str) and image[k] for k in ("root", "main"))
                            or not isinstance(image["modules"], list)
                            or not all(isinstance(m, str) and m for m in image["modules"])
                            or image["modules"] != sorted(set(image["modules"])) or image["main"] not in image["modules"]):
                        raise ProtocolError("Incomplete linked module inventory")
                absent = proof.get("absent_operations", [])
                if not isinstance(absent, list):
                    raise ProtocolError("Invalid executable operation inventory")
                for item in absent:
                    if (not isinstance(item, list) or len(item) != 3 or not all(isinstance(s, str) for s in item)
                            or tuple(item) not in requested):
                        raise ProtocolError("Executable absence refers to an unrequested operation")
                sites = proof.get("inline_calls", [])
                if not isinstance(sites, list):
                    raise ProtocolError("Invalid executable call sites")
                if "outbound_url_hosts" in proof and not validate_outbound_url_hosts(proof["outbound_url_hosts"]):
                    raise ProtocolError("Invalid outbound URL source evidence")
                entries = proof.get("host_entry_calls", [])
                if (not isinstance(entries, list) or any(not isinstance(item, dict)
                        or not isinstance(item.get("host_input"), dict) or not item["host_input"].get("entry") for item in entries)):
                    raise ProtocolError("Missing hostname entry evidence")
                for item in [*sites, *entries]:
                    op = item.get("operation") if isinstance(item, dict) else None
                    site = item.get("site") if isinstance(item, dict) else None
                    if (not isinstance(op, list) or not all(isinstance(s, str) for s in op)
                            or tuple(op) not in requested or op in absent or not isinstance(site, dict)
                            or not all(isinstance(site.get(k), str) and site[k] for k in ("file", "function", "detail"))
                            or not isinstance(site.get("sha256"), str) or not re.fullmatch("[0-9a-f]{64}", site["sha256"])
                            or not all(type(site.get(k)) is int and site[k] > 0 for k in ("line", "column"))):
                        raise ProtocolError("Unbound or incomplete inline call evidence")
                    if "caller_module" in item:
                        owner = item["caller_module"]
                        if (not isinstance(owner, dict) or set(owner) != {"path", "version", "file"}
                                or not all(isinstance(v, str) and v for v in owner.values())):
                            raise ProtocolError("Incomplete inline caller module")
                        member = PurePosixPath(owner["file"])
                        if (not member.parts or member.as_posix() != owner["file"] or ".." in member.parts
                                or PureWindowsPath(owner["file"]).anchor or "\\" in owner["file"]):
                            raise ProtocolError("Invalid source path in inline caller module")
                    if "host_input" in item and not validate_host_input(item):
                        raise ProtocolError("Invalid source-bound hostname input")
            elif reply.get("status") != "UNKNOWN" or proof is not None:
                raise ProtocolError("Invalid executable scope response")
            self.record["executable_scope"] = reply
        return self.record["executable_scope"]["proof"]

    def domain_static_paths(self):
        """Obtain source-bound objects from the Go snapshot, once per analysis."""
        if not self.domain_static:
            return []
        if "domain_static_paths" not in self.record:
            request = {"query": "domain_static_paths", "protocol_version": VERSION,
                       "request_id": "domain-static-paths", "snapshot_id": self.snapshot_id}
            reply = self._exchange(request)
            if (any(reply.get(key) != request[key] for key in ("request_id", "snapshot_id", "protocol_version"))
                    or reply.get("status") != "OK" or not isinstance(reply.get("paths"), list)):
                raise ProtocolError("Invalid domain path response for this open snapshot")
            for path in reply["paths"]:
                if (not isinstance(path, dict) or not isinstance(path.get("model"), str)
                        or not isinstance(path.get("operation"), dict)
                        or not all(isinstance(path["operation"].get(k), str) and path["operation"][k]
                                   for k in ("module", "package", "symbol"))
                        or not isinstance(path.get("object_types"), list) or not path["object_types"]
                        or not all(isinstance(name, str) for name in path["object_types"])
                        or not isinstance(path.get("properties"), dict) or not path["properties"]
                        or not isinstance(path.get("evidence"), list) or not path["evidence"]
                        or not all(isinstance(point, dict) and point.get("file") and point.get("sha256")
                                   and type(point.get("line")) is int and point["line"] > 0
                                   and type(point.get("column")) is int and point["column"] > 0
                                   for point in path["evidence"])):
                    raise ProtocolError("A domain path lacks an operation, bound object or typed evidence")
            self.record["domain_static_paths"] = reply
        return self.record["domain_static_paths"]["paths"]

    def check_request(self, request):
        """Validate and correlate a v2 query against the already open snapshot."""
        if self.process.poll() is not None:
            raise GoError("Go session is closed")
        try:
            wire = self.runner._wire_request(request)
            if wire["snapshot_id"] != self.snapshot_id:
                raise ProtocolError("Request snapshot_id differs from the open session")
            enumerating = wire.get("query") == INSTANCES_QUERY
            selecting = "instance_ref" in wire
            if (enumerating or selecting) and not getattr(self, "http_instances", False):
                raise ProtocolError("Invocation enumeration/selection requires negotiated http-instances/1")
            if selecting:
                require_instance(wire, self.instances)
            is_http_joint = (wire.get("query") == "joint_feasibility" and
                (any(ref.endswith("/http/0") for ref in wire["cases"])
                 or any(value in ("shared_http_call", "shared_http_argument") for value in wire["bindings"].values())))
            if is_http_joint:
                if not getattr(self, "http_joint", False):
                    raise ProtocolError("HTTP joint request requires negotiated http-joint/1")
                require_recorded_http_cases(wire, self.http_cases)
            response = self._exchange(wire)
            if enumerating:
                validate_response(response, wire)
                if response["status"] == "ERROR":
                    raise GoCheckError(response)
                remember_enumeration(self.instances, wire, response)
                return response
            http_basis = response.get("basis", {})
            if "call_coverage" in http_basis and not getattr(self, "call_coverage", False):
                raise ProtocolError("Universal call evidence requires negotiated call coverage")
            if any(field in http_basis for field in ("http_case", "http_joint")) and not getattr(self, "http_joint", False):
                raise ProtocolError("HTTP joint evidence requires negotiated http-joint/1")
            parser_proof = response.get("basis", {}).get("parser_class")
            if parser_proof is not None:
                if not getattr(self, "parser_classes", False):
                    raise ProtocolError("Parser-class proof requires negotiated parser-class/1")
                _shape("parser-class", parser_proof)
                validate_parser_class(response, wire, self.parser_receipts)
            if (getattr(self, "parser_classes", False) and parser_class_request(wire) is not None
                    and response.get("status") in ("TRUE", "FALSE") and parser_proof is None):
                raise ProtocolError("A definite parser-class result requires its model and domain proof")
            if "class_property" in response.get("basis", {}) and not getattr(self, "class_shapes", False):
                raise ProtocolError("Class-property proof requires negotiated shape/1")
            if (getattr(self, "class_shapes", False) and shape_request(wire) is not None
                    and response.get("status") in ("TRUE", "FALSE") and "class_property" not in response.get("basis", {})):
                raise ProtocolError("A definite class result requires its shape/1 proof")
            validate_response(response, wire, extended_inventory=getattr(self, "extended_inventory", False),
                              extended_coverage=getattr(self, "call_coverage", False))
            if "call_coverage" in http_basis:
                proof = http_basis["call_coverage"]
                roots = set(self.operation_scope["initial_packages"])
                loaded = roots | set(self.operation_scope["outside_initial_packages"])
                if not set(proof["packages"]).issubset(loaded):
                    raise ProtocolError("Call coverage refers to a package outside the loaded snapshot")
                if ((wire["condition"]["parameters"].get("state") == "executed" or http_basis["code"] == "declaring_package_absent")
                        and self.operation_scope["outside_executable_builds"]):
                    raise ProtocolError("Static execution absence requires a closed executable build")
                if (http_basis["code"] == "declaring_package_absent"
                        and (proof["package"] in loaded or set(proof["packages"]) != roots)):
                    raise ProtocolError("Package absence proof disagrees with the loaded executable roots or imports")
            validate_instance_response(response, wire, self.instances)
            if "http_joint" in http_basis:
                validate_http_joint(response, wire, self.http_cases)
            elif is_http_joint and response.get("status") in ("TRUE", "FALSE"):
                raise ProtocolError("A definite HTTP joint result requires correlated case receipts and proof")
            sequence = response["basis"].get("sequence")
            if sequence is not None:
                trace = self.trace_info or {}
                if sequence["raw_sha256"] != trace.get("raw_sha256") or sequence["run_id"] != trace.get("run_id"):
                    raise ProtocolError("Sequence evidence differs from the attached run or native capture")
                for pair in sequence["pairs"]:
                    for pointer in pair["source_pointers"]:
                        _, collection, index = pointer.split("/")
                        if int(index) >= trace["record_counts"].get(collection, 0):
                            raise ProtocolError(f"Unresolved trace evidence pointer {pointer}")
            observations = response["basis"].get("observations", [])
            if observations:
                pointers = {row["pointer"] for row in (self.context_info or {}).get("values", [])}
                if any(ref["pointer"] not in pointers for ref in observations):
                    raise ProtocolError("Response observation pointer does not resolve in the attached context")
            if response["status"] == "ERROR":
                raise GoCheckError(response)
            remember_http_case(self.http_cases, wire, response)
            return response
        except BaseException:
            # No subsequent caller may reuse a failed or desynchronised exchange.
            self.process.kill()
            raise

    def enumerate_instances(self, request, *, limits=None):
        """Enumerate one reachable-operation template in this immutable session."""
        return self.check_request(enumeration_request(request, limits=limits))


@contextmanager
def open_session(runner):
    if runner.binary is None:
        raise GoError("Go helper has not been built")
    command = [str(runner.binary), "--session", str(ROOT)]
    record = {"command": command, "cwd": runner.project.as_posix()}
    runner.commands.append(record)
    # stderr may grow while checks are in progress; a file avoids a full pipe.
    with tempfile.TemporaryFile() as stderr, ThreadPoolExecutor(max_workers=1) as reader:
        try:
            process = subprocess.Popen(command, cwd=runner.project, env=runner.target_env,
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr)
        except OSError as exc:
            record.update(exit_code=None, error=str(exc))
            raise GoError(f"Could not start the Go session: {exc}") from exc
        session = GoSession(runner, process, reader, record)
        try:
            session._open()
            yield session
            process.stdin.close()  # EOF is the clean shutdown message.
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired as exc:
                raise GoError("Go session did not exit after EOF") from exc
            if process.returncode:
                raise GoError(f"Go session exited with code {process.returncode}")
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()
            try:
                process.stdin.close()
            except BrokenPipeError:
                pass
            process.stdout.close()
            stderr.seek(0)
            log = stderr.read().decode("utf-8", errors="replace").strip()
            record.update(exit_code=process.returncode, stderr=log, events=[])
            for line in log.splitlines():
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue  # Keep any plain Go runtime diagnostic in stderr.
                if isinstance(entry, dict) and "event" in entry:
                    record["events"].append(entry)
