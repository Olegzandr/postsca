import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile

from .cyclonedx import normalize


def reject_constant(value):
    raise ValueError(f"Недопустимое значение JSON: {value}")


def bounded_integer(maximum):
    def parse(value):
        try:
            number = int(value)
        except ValueError as exc:
            raise argparse.ArgumentTypeError("Требуется целое число") from exc
        if not 1 <= number <= maximum:
            raise argparse.ArgumentTypeError(f"Допустимый диапазон: 1..{maximum}")
        return number
    return parse


def write_report(path, report):
    # Replace only after the complete report has been written and closed.
    tmp = NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n",
                             dir=path.parent, delete=False)
    try:
        with tmp:
            json.dump(report, tmp, ensure_ascii=False, indent=2, allow_nan=False)
            tmp.write("\n")
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(prog="postsca")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (("prepare", "Нормализовать находки SCA"),
                            ("generate-missing", "Сформировать отсутствующие профили Go по SCA-отчёту"),
                            ("analyze", "Проверить сценарии профиля на Go-проекте")):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("--sca-format", required=True, choices=["cyclonedx-json"])
        command.add_argument("--sca", required=True, type=Path)
        command.add_argument("--out", required=True, type=Path)
        command.add_argument("--profiles", required=name != "prepare", type=Path,
                             help="Каталог редакций профилей уязвимостей с index.json")
        if name != "prepare":
            command.add_argument("--generation-work", type=Path,
                                 help="Каталог попыток формирования (по умолчанию profile-generation рядом с --out)")
            command.add_argument("--source-package", type=Path,
                                 help="Сохранённый пакет или каталог пакетов источников для повторного запуска")
            command.add_argument("--generation-model", help="Модель генератора и независимого проверяющего")
        if name == "generate-missing":
            command.add_argument("--draft", type=Path,
                                 help="Исправленный JSON-профиль для независимой проверки совпадающей пары")
            command.add_argument("--draft-report", type=Path,
                                 help="Исходный generation-report.json того же --draft с вопросами для повторного ревью")
        if name == "analyze":
            command.add_argument("--generate-missing", action="store_true",
                                 help="Сформировать отсутствующие Go-профили и использовать допущенные редакции")
            command.add_argument("--analysis-mode", choices=["auto", "registry"], default="auto",
                                 help="registry проверяет поддержанные условия старых редакций в общей Go-сессии")
            command.add_argument("--project", required=True, type=Path, help="Корень Go-модуля с go.mod")
            command.add_argument("--go", default=os.environ.get("POSTSCA_GO", "go"), help="Путь к Go >=1.26")
            command.add_argument("--cache", type=Path, default=Path(".postsca-cache"))
            command.add_argument("--package", default=".", help="Один пакет main внутри проекта")
            command.add_argument("--max-call-instances", type=bounded_integer(128), default=128,
                                 help="Лимит экземпляров вызова в поддержанном обходе registry (1..128)")
            command.add_argument("--max-analysis-steps", type=bounded_integer(4096), default=4096,
                                 help="Лимит шагов обхода registry (1..4096); достижение означает неполноту")
            command.add_argument("--goos", help="Целевая GOOS (по умолчанию ОС Go toolchain)")
            command.add_argument("--goarch", help="Целевая GOARCH (по умолчанию архитектура Go toolchain)")
            command.add_argument("--tags", default="", help="Build tags через запятую")
            command.add_argument("--trace", type=Path, help="Наблюдения одного запуска Go (JSON trace 2.0.0)")
            command.add_argument("--context", type=Path, help="Явные наблюдения целевой конфигурации (JSON context 2.0.0)")
            command.add_argument("--source-review", type=Path, help="Заключение по исходникам о допустимых входах вызова (JSON context 2.0.0)")
            command.add_argument("--configuration-id", default="default", help="Выбранная конфигурация цели для сопоставления контекста")
            command.add_argument("--control-experiment", type=Path,
                                 help="Манифест конечной серии контролируемых испытаний значений")
    admission = commands.add_parser("admit", help="Зарегистрировать профиль по решению независимого проверяющего")
    admission.add_argument("--package", required=True, type=Path,
                           help="Распакованный пакет с drafts/profile.json и reports/verification.json")
    admission.add_argument("--profiles", required=True, type=Path, help="Целевое хранилище профилей")
    admission.add_argument("--out", required=True, type=Path, help="Машиночитаемое решение вне пакета и хранилища")
    args = parser.parse_args()
    if (args.command == "analyze" and not args.generate_missing
            and any((args.generation_work, args.source_package, args.generation_model))):
        parser.error("Параметры формирования профилей для analyze требуют --generate-missing")

    if args.command == "admit":
        return admit(args)

    try:
        data = args.sca.read_bytes()
        if args.out.exists() and args.out.samefile(args.sca):
            raise ValueError("Выходной файл совпадает с входным отчётом")
        document = json.loads(data, parse_constant=reject_constant)
        source = {"path": args.sca.as_posix(), "format": args.sca_format,
                  "sha256": hashlib.sha256(data).hexdigest()}
        report = normalize(document, source)
        # os.replace writes the directory entry itself, even if the final component is a symlink.
        output_entry = args.out.parent.resolve() / args.out.name
        if args.profiles is not None:
            profiles_dir = args.profiles.resolve()
            if output_entry.is_relative_to(profiles_dir) or args.out.resolve().is_relative_to(profiles_dir):
                raise ValueError("Выходной файл должен находиться вне каталога профилей")
            try:
                from .profile_store import ProfileStore
            except ModuleNotFoundError as exc:
                raise ValueError("Для --profiles установите зависимости: python -m pip install -r requirements.txt") from exc
            store = ProfileStore(args.profiles)
            store.attach(report)
        if args.command == "generate-missing" or (args.command == "analyze" and args.generate_missing):
            from .missing_profiles import generate_missing
            work = args.generation_work or args.out.parent / "profile-generation"
            draft = getattr(args, "draft", None)
            draft_report = getattr(args, "draft_report", None)
            if draft_report is not None and draft is None:
                raise ValueError("--draft-report применяется только вместе с --draft")
            if draft_report is not None and args.out.exists() and args.out.samefile(draft_report):
                raise ValueError("Выходной файл совпадает с исходным отчётом генератора")
            if draft is not None and args.out.exists() and args.out.samefile(draft):
                raise ValueError("Выходной файл совпадает с исправленным профилем")
            if work.resolve().is_relative_to(args.profiles.resolve()):
                raise ValueError("Каталог попыток формирования должен находиться вне хранилища профилей")
            if args.source_package:
                source_dir = args.source_package.resolve()
                if output_entry.is_relative_to(source_dir) or args.out.resolve().is_relative_to(source_dir):
                    raise ValueError("Выходной файл должен находиться вне сохранённого пакета источников")
            if args.out.is_dir():
                raise ValueError("Путь --out указывает на каталог")
            with NamedTemporaryFile(dir=args.out.parent):
                pass  # Check the output directory before registering any new revision.
            store = generate_missing(report, store, work=work, source_package=args.source_package,
                                     model=args.generation_model, draft=draft.read_bytes() if draft is not None else None,
                                     draft_report=draft_report.read_bytes() if draft_report is not None else None)
        completed = True
        if args.command == "analyze":
            from .analyze import analyze
            completed = analyze(report, store, project=args.project, go=args.go, cache=args.cache,
                                goos=args.goos, goarch=args.goarch, package=args.package,
                                tags=[tag for tag in args.tags.split(",") if tag], trace=args.trace,
                                control_experiment=args.control_experiment, context=args.context, source_review=args.source_review,
                                configuration_id=args.configuration_id, analysis_mode=args.analysis_mode,
                                max_call_instances=args.max_call_instances, max_analysis_steps=args.max_analysis_steps)
        write_report(args.out, report)
        if not completed:
            print("Анализ не завершён; основания ошибки сохранены в analysis.technical_result", file=sys.stderr)
            return 2
    except (ValueError, OSError, RecursionError) as exc:
        print(f"Ошибка {args.command} ({args.sca}): {exc}", file=sys.stderr)
        return 2
    return 0


def admit(args):
    """Bind the review decision; registration owns the atomic store transaction."""
    safe_output = False
    decision = None
    observed_hashes = {"profile_sha256": None, "report_sha256": None, "manifest_sha256": None}
    try:
        package = args.package.resolve()
        store = args.profiles.resolve()
        output = args.out.resolve()
        if output.is_dir():
            raise ValueError("Путь --out указывает на существующий каталог; требуется файл решения")
        if output.is_relative_to(package) or output.is_relative_to(store):
            raise ValueError("Решение --out должно находиться вне пакета и хранилища")
        if package.is_relative_to(store) or store.is_relative_to(package):
            raise ValueError("Пакет источников и хранилище должны быть отдельными каталогами")
        safe_output = True
        # Detect an unusable output directory before committing an active revision.
        with NamedTemporaryFile(dir=args.out.parent):
            pass
        from .evidence_validation import local_path
        # Record the attempted inputs even when their review fails validation.
        # These hashes identify observed bytes, not an admission or authenticity claim.
        for key, name in (("profile_sha256", "drafts/profile.json"),
                          ("report_sha256", "reports/verification.json"),
                          ("manifest_sha256", "package-manifest.json")):
            try:
                observed_hashes[key] = hashlib.sha256(local_path(name, package).read_bytes()).hexdigest()
            except (ValueError, OSError, RuntimeError):
                pass
        from .admission_validation import validate_admission
        from .admission_store import register_admission
        validated = validate_admission(package, allow_historical_replay=True)
        decision = register_admission(args.profiles, validated)
        write_report(args.out, decision)
        return 0
    except (ValueError, OSError, RuntimeError, RecursionError, ImportError) as exc:
        if decision is not None:
            # Registration already committed; its durable .decision remains valid.
            # Never mislabel a published revision as a rejected admission.
            print(json.dumps(decision, ensure_ascii=False, allow_nan=False))
            print(f"Редакция зарегистрирована, но запись --out не удалась: {exc}", file=sys.stderr)
            return 2
        if safe_output:
            try:
                write_report(args.out, {"admission_version": 1, "status": "rejected", "activation_allowed": False,
                                        "package": args.package.as_posix(),
                                        **observed_hashes,
                                        "reason": str(exc)})
            except OSError as output_error:
                print(f"Не удалось сохранить решение: {output_error}", file=sys.stderr)
        print(f"Ошибка admit ({args.package}): {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
