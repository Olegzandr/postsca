"""Write an observation context with the selected Go executable and parsed source identifiers."""
import argparse
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from postsca.decision_json import dump_request, load_exact_document
from postsca.external_inputs import validate_context
from postsca.go_runner import GoRunner
from postsca.target_context import context_identity


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--package", default=".")
    parser.add_argument("--tags", default="")
    parser.add_argument("--goos")
    parser.add_argument("--goarch")
    parser.add_argument("--go", default=os.environ.get("POSTSCA_GO", "go"))
    parser.add_argument("--cache", type=Path, default=Path(".postsca-cache"))
    parser.add_argument("--configuration-id", default="default")
    parser.add_argument("--values", type=Path, help="JSON array of operator-supplied observations")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    runner = GoRunner(args.project, package=args.package, tags=[t for t in args.tags.split(",") if t],
                      goos=args.goos, goarch=args.goarch, go=args.go, cache=args.cache)
    values = [] if args.values is None else load_exact_document(args.values.read_bytes())
    doc = {"protocol_version": "2.0.0", **context_identity(runner, args.configuration_id), "values": values}
    problems = validate_context(doc)
    if problems:
        parser.error(f"{problems[0]['pointer']}: {problems[0]['message']}")
    args.out.write_text(dump_request(doc) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
