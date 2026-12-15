"""Подготовка зависимостей Go, проверка PostSCA и запуск примера."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
ANALYZER = "postsca/go_analyzer"
EXAMPLE = "tests/fixtures/yaml/http"
PUBLIC_FIXTURES = (
    "tests/fixtures/yaml/literal", "tests/fixtures/yaml/file", "tests/fixtures/yaml/fixed",
    "tests/fixtures/bluemonday/plus", "tests/fixtures/bluemonday/minus",
    "tests/fixtures/stage2-call-bindings/app", "tests/fixtures/planner-any/app",
    "tests/fixtures/planner-eof/app", "tests/fixtures/yaml-shape-registry/app",
)
LOCAL_FIXTURES = ("tests/fixtures/http-joint/app", "tests/fixtures/joint-receiver/app")


def test_environment(go):
    cache = ROOT / ".postsca-cache"
    env = os.environ.copy()
    for name in ("GOROOT", "GOOS", "GOARCH", "GOEXPERIMENT", "PYTHONPATH", "OPENAI_API_KEY",
                 "POSTSCA_TEST_LOCAL_CACHE"):
        env.pop(name, None)
    env.update(
        POSTSCA_GO=go, PATH=str(Path(go).parent) + os.pathsep + env.get("PATH", ""),
        GOENV="off", GOWORK="off", GOTOOLCHAIN="local", GOFLAGS="-mod=readonly",
        CGO_ENABLED="0", GOPACKAGESDRIVER="off",
        PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1",
    )
    for key, folder in (("GOPATH", "gopath"), ("GOCACHE", "build"), ("GOMODCACHE", "mod"),
                        ("GOTMPDIR", "tmp")):
        path = cache / folder
        path.mkdir(parents=True, exist_ok=True)
        env[key] = str(path)
    env.update(TMP=env["GOTMPDIR"], TEMP=env["GOTMPDIR"], TMPDIR=env["GOTMPDIR"])
    return env


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", choices=["all", "python", "go", "example"], nargs="?", default="all")
    args = parser.parse_args()
    go = shutil.which(os.environ.get("POSTSCA_GO", "go"))
    if not go:
        parser.error("Установите Go 1.26 и добавьте go в PATH либо задайте POSTSCA_GO")
    env = test_environment(go)

    def run(*command, **overrides):
        print("+", *command, flush=True)
        subprocess.run(command, cwd=ROOT, env={**env, **overrides}, check=True)

    run(go, "version")
    for module in (ANALYZER, EXAMPLE):
        run(go, "-C", module, "mod", "download")
    if args.suite in ("python", "all"):
        for module in PUBLIC_FIXTURES:
            run(go, "-C", module, "mod", "download")
        # Два модуля созданы для тестов. Не отправляем их имена во внешние сервисы.
        for module in LOCAL_FIXTURES:
            run(go, "-C", module, "mod", "download",
                GOPROXY=(ROOT / "tests/fixtures/go-proxy").as_uri(),
                GONOSUMDB="example.org/*", GONOPROXY="none")
    if args.suite in ("go", "all"):
        run(go, "-C", ANALYZER, "test", "-count=1", "-timeout=30m", "./...")
    if args.suite in ("python", "all"):
        run(sys.executable, "-m", "unittest", "discover", "-v")
    if args.suite in ("example", "all"):
        out = ROOT / "reports" / "example.json"
        out.parent.mkdir(exist_ok=True)
        run(sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
            "--sca", "tests/fixtures/sca-evidence/trivy-yaml-http.cdx.json", "--profiles", "profiles",
            "--project", EXAMPLE, "--package", ".", "--goos", "linux",
            "--goarch", "amd64", "--out", str(out))
        report = json.loads(out.read_bytes())
        analysis = report["analysis"]
        finding, = report["findings"]
        row, = analysis["findings"]
        verdict = row["cve_result"]["verdict"]
        print(f"{finding['vulnerability_id']} | {verdict} | {out}")
        if (analysis["technical_result"]["status"] != "COMPLETE"
                or finding["vulnerability_id"] != "CVE-2019-11254"
                or row["profile"]["status"] != "selected" or verdict != "EXPLOITATION_POSSIBLE"):
            raise SystemExit("Контрольный пример не дал ожидаемого результата")


if __name__ == "__main__":
    main()
