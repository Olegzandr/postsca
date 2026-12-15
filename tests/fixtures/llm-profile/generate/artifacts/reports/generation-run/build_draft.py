"""Serialize this run's authored draft and claims; no model/API/content review."""
from __future__ import annotations

from datetime import datetime, timezone, timedelta
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUN = ROOT / "reports/generation-run"
DRAFTS = ROOT / "drafts"
DRAFTS.mkdir(exist_ok=True)


def read(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


def write(path, value):
    (ROOT / path).write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def artifact(path):
    return {"path": path, "sha256": hashlib.sha256((ROOT / path).read_bytes()).hexdigest()}


sources = {r["id"]: r for r in read("sources.json")["sources"]}
fragments = {r["id"]: r for r in read("fragments.json")["fragments"]}


def evidence(*ids, report=False):
    key = "source_id" if report else "source"
    return [{key: fragments[i]["source_id"], "locator": "fragment:" + i} for i in ids]


def support(basis, rationale, *ids):
    return {"basis": basis, "rationale": rationale, "evidence": evidence(*ids)}


request = "Выполни задание `evidence/CVE-2019-11254/tasks/generate.md`. Используй уже собранный пакет и сохрани черновик профиля и отчёт по заданию.\n"
(RUN / "request.md").write_text(request, encoding="utf-8")
(RUN / "task-prompt.md").write_bytes((ROOT / "tasks/generate.md").read_bytes())
metadata_path = "reports/generation-run/metadata.json"
if not (ROOT / metadata_path).exists():
    write(metadata_path, {
        "run_id": "cve-2019-11254-generation-1",
        "started_at": read("reports/package-check.json")["checked_at_utc"],
        "start_definition": "Timestamp of the first package integrity check in this generation turn.",
        "model": None, "model_parameters": None,
        "limitations": [
            "The desktop session does not expose an exact reproducible model deployment ID, sampling parameters, seed, or full service request/response payload.",
            "Recorded prompt comprises the exact current user instruction and the task file; inaccessible service context is not claimed to be captured.",
            "The available authored response consists of drafts/profile.json, drafts/generation-report.json and reports/generation-run/response.md; hidden reasoning is not an output artifact.",
            "Read-only assistants contributed source extraction and representation advice within generation; no independent content review was performed.",
        ],
        "evidence_policy": "Only the frozen package. No web retrieval, old manual profile, control application, or active store used as CVE evidence.",
        "repair_attempt": 0,
        "artifact_scope": "Draft only; no activation or project analysis.",
    })
metadata = read(metadata_path)

range_support = support("derived",
    "В Go DB для точного gopkg.in/yaml.v2 записаны SEMVER events introduced=0 и fixed=2.2.8. "
    "Перевод в Go-версии: один интервал без конкретной нижней границы, верхняя v2.2.8 исключена. "
    "introduced=0 не объявляется реальным релизом v0.0.0. Тег v2.2.8 указывает на исправление, v2.2.7 — на его родителя; "
    "go.mod связывает код с тем же модулем. Аудит всех прежних релизов отдельно не выполнялся; широкий диапазон взят из базы, а не выведен из двух тегов.",
    "db.target.package", "db.target.range", "module.before", "module.fix", "release.v2.2.7", "release.v2.2.8", "fix.sha", "fix.parent")

conditions = [
    {"id": "reachable", "kind": "operation", "parameters": {"subject": "parse", "state": "reachable"},
     "support": support("derived",
         "Для возможности эффекта выбранный вызов Unmarshal должен быть достижим в совместимом варианте исполнения. "
         "Одна зависимость/декларация не вызывает разбор. Unmarshal передаёт байты в unmarshal и newParser, затем выполняется parse. "
         "reachable означает возможность такого выполнения, а не наблюдение executed; фактическая достижимость конкретного проекта здесь не установлена.",
         "api.Unmarshal", "api.unmarshal_path", "parser.input", "test.assertions")},
    {"id": "control", "kind": "data_control",
     "parameters": {"subject": "input", "actor": "actor", "extent": "choose", "at": "parse"},
     "support": support("derived",
         "Go DB связывает DoS-вектор с user supplied input, уведомление — с отправляемым пользователем YAML; "
         "API принимает байты первым аргументом. Выбран узкий сценарий, в котором субъект вне границы доверия способен выбирать "
         "байты именно этого аргумента к моменту этого вызова. choose — достаточная специализация выбранного сценария, "
         "не утверждение, что полное управление необходимо для всех вариантов CVE; одной неуточнённой influence недостаточно для данного доказательства. "
         "Авторизованный клиент тоже может быть недоверенным относительно содержимого YAML. HTTP и права Kubernetes не являются обязательными условиями библиотеки.",
         "db.description", "advisory.impact", "api.Unmarshal", "parser.input")},
    {"id": "shape", "kind": "data_property",
     "parameters": {"subject": "input", "feature": "yaml.input", "operator": "matches_class",
                    "expected": {"literal": "yaml.scanner_pathological_nesting"}, "at": "parse", "interpretation": "feasible"},
     "support": support("derived",
         "В затронутом сканере повторно обходятся кандидаты simple_keys; исправление заменяет поиск индексом по token number. "
         "Добавленный конечный regression/benchmark использует вложенные потоковые коллекции без aliases; PR описывает лишние затраты CPU. "
         "Это обосновывает узкий зарегистрированный scanner-класс, а не любой YAML, любую вложенность или любой alias. "
         "feasible требует существования входа этого класса, который выбранный actor может подать в input того же parse "
         "после всех ограничений размера/структуры/содержимого и преобразований на том же пути. Возможность выбрать байты сама по себе этого не доказывает. "
         "Предел 10000 и размер/время из примера не превращаются в универсальную границу класса или безопасности; actual-пayload в исходниках не требуется.",
         "pr.mechanism", "fix.message", "scanner.before_lookup", "fix.hunk.3", "test.new_case", "test.assertions",
         "test.benchmark", "scanner.existing_depth_limit", "decoder.existing_alias_guard")},
]

profile = {
    "$schema": "urn:vkr:cve-profile:schema:0.1.2", "schema_version": "0.1.2", "catalog_version": "0.1.1",
    "profile_id": "cve-2019-11254:evidence-draft", "revision": 1,
    "updated_on": datetime.now(timezone(timedelta(hours=3))).date().isoformat(),
    "vulnerability": {"id": "CVE-2019-11254", "aliases": ["GO-2020-0036", "GHSA-wxc4-f4m6-wwqv"]},
    "components": [{"id": "yaml_v2", "ecosystem": "Go", "name": "gopkg.in/yaml.v2",
                    "affected": {"scheme": "go", "mode": "ranges",
                                 "intervals": [{"upper": {"value": "v2.2.8", "inclusive": False}}],
                                 "fixed_releases": ["v2.2.8"], "support": range_support}}],
    "sources": [],
    "coverage": {
        "mode": "selected_scenarios", "component_refs": ["yaml_v2"],
        "description": "Один сценарий потенциальных чрезмерных алгоритмических затрат CPU внутри Unmarshal для выбираемого недоверенным субъектом входа scanner-класса. "
                       "Не утверждает фактически измеренную стоимость, завершение вызова при внешнем прекращении процесса, исчерпание ресурсов или недоступность службы.",
        "support": support("derived",
            "Go DB перечисляет несколько API и связывает запись с конкретным исправлением. Код/регрессионный пример подтверждают отдельный scanner-путь через Unmarshal. "
            "Из этих материалов не следует исчерпывающий перечень всех способов эксплуатации; поэтому выбирается частичный охват, без заявления полноты.",
            "db.target.symbols", "db.references", "api.Unmarshal", "test.assertions", "fix.message"),
        "known_gaps": [
            "Не построены самостоятельные сценарии UnmarshalStrict и (*Decoder).Decode; у Decode явный аргумент 0 — назначение результата, вход связан с NewDecoder/receiver.",
            "Эквивалентность формулировки Go DB unbounded aliasing и исправленного scanner-механизма не установлена; сценарий не объявляет aliases необходимыми и не охватывает все alias-варианты.",
            "Не описаны все случаи частичного влияния на вход, комбинации API, исторические реализации и другие механизмы CVE; отдельного доказательства полноты нет.",
            "Service DoS, измеримый порог CPU, бюджеты, изоляция и внешнее прекращение процесса требуют иных сведений/модели; они не следуют из выбранного локального алгоритмического эффекта.",
        ],
    },
    "scenarios": [{
        "id": "scanner_cpu", "title": "Алгоритмические затраты сканера при Unmarshal выбираемого YAML-входа",
        "effect": "excessive_cpu_consumption", "component_refs": ["yaml_v2"],
        "bindings": [
            {"id": "parse", "kind": "operation", "selector": {"kind": "symbol", "component": "yaml_v2", "names": ["Unmarshal"]},
             "description": "Один конкретный вызов gopkg.in/yaml.v2.Unmarshal в выбранном варианте исполнения; не имя произвольной обёртки и не множество независимых вызовов."},
            {"id": "input", "kind": "value", "selector": {"kind": "argument", "of": "parse", "index": 0},
             "description": "Последовательность байтов in первого явного аргумента именно parse в момент вызова, после ограничений и преобразований входного пути."},
            {"id": "actor", "kind": "principal", "selector": {"kind": "role", "role": "actor.untrusted"},
             "description": "Один субъект вне границы доверия к содержимому input, способный выбирать его; не обязательно анонимный, удалённый или неавторизованный клиент."},
        ],
        "conditions": conditions,
        "logic": {"all": [{"condition": "reachable"}, {"condition": "control"}, {"condition": "shape"}]},
        "support": support("derived",
            "При применимой версии совместный свидетель — один достижимый parse, его input и один actor, способный выбрать допускаемый на том же пути вход scanner-класса. "
            "Такой ввод приводит к повторной обработке simple_keys в обычном исполнении разбора; исправление и добавленный benchmark связывают это с лишней алгоритмической работой. "
            "Три независимо истинных факта о разных вызовах/входах не удовлетворяют формуле. Потенциальный эффект отличается от executed, измеренного CPU и DoS всей службы. "
            "Дополнительная авторизация Kubernetes, отключение глубинной/alias-защиты или отсутствие любой защиты не вводятся как обязательные условия: "
            "пример работает в описываемом scanner-пути при уже существующих ограничениях. Входные защиты учитываются shape; фактический runtime-бюджет и внешнее прекращение процесса не моделируются как уже доказанные.",
            "db.references", "db.description", "api.unmarshal_path", "parser.input", "scanner.before_lookup", "fix.message", "fix.hunk.3",
            "test.new_case", "test.assertions", "pr.measurement", "scanner.existing_depth_limit", "decoder.existing_alias_guard"),
        "known_gaps": [
            "Нет универсального числового порога размера, глубины или времени; TestLimits проверяет error/nil, а опубликованные результаты benchmark не являются измерением этого запуска.",
            "Не утверждается конкретный payload либо фактически достигнутый эффект проекта; ограничения входа и совместимость условий предстоит устанавливать по его коду.",
            "Источники не задают критерий предотвращения локальной алгоритмической стоимости посредством произвольных внешних CPU-budget/kill-механизмов. Более сильный сценарий фактически накопленной стоимости или отказа службы здесь не заявлен.",
        ],
    }],
}


def profile_source_ids(value):
    result = set()
    if isinstance(value, dict):
        if set(value) == {"source", "locator"}:
            result.add(value["source"])
        for child in value.values():
            result.update(profile_source_ids(child))
    elif isinstance(value, list):
        for child in value:
            result.update(profile_source_ids(child))
    return result


for source_id in sorted(profile_source_ids(profile)):
    row = sources[source_id]
    record = {k: row[k] for k in ("id", "kind", "url", "title", "retrieved_on")}
    if record["kind"] == "release":
        record["kind"] = "documentation"
    if row.get("revision") is not None:
        record["revision"] = row["revision"]
    profile["sources"].append(record)
write("drafts/profile.json", profile)

claims = []


def claim(cid, pointer, statement, basis, rationale, *ids):
    claims.append({"id": cid, "profile_pointer": pointer, "statement": statement,
                   "basis": basis, "evidence": evidence(*ids, report=True), "rationale": rationale})


claim("identity_cve", "/vulnerability/id", "CVE-2019-11254 относится к записи GO-2020-0036.", "stated",
      "CVE указан среди aliases записи; advisory называет тот же CVE.", "db.identity", "db.aliases", "advisory.identity")
claim("alias_go", "/vulnerability/aliases/0", "GO-2020-0036 — идентификатор той же записи.", "stated", "Прямое поле id Go DB.", "db.identity", "db.aliases")
claim("alias_ghsa", "/vulnerability/aliases/1", "GHSA-wxc4-f4m6-wwqv — доступный псевдоним.", "stated", "Прямое значение aliases Go DB.", "db.aliases")
claim("ecosystem", "/components/0/ecosystem", "Экосистема — Go.", "stated", "affected[0].package.ecosystem.", "db.target.package")
claim("module", "/components/0/name", "Целевой module/import path — gopkg.in/yaml.v2.", "stated", "Совпадают package и imports Go DB, go.mod обеих редакций и mod-файлы выпусков.", "db.target.package", "db.target.symbols", "module.before", "module.fix", "proxy.v2.2.7.module", "proxy.v2.2.8.module")
claim("range_scheme", "/components/0/affected/scheme", "Диапазон сравнивается как Go semver.", "derived", "Исходный SEMVER относится к Go-модулю; реальные имена выпусков содержат префикс v. Это преобразование схемы сравнения, не новый диапазон.", "db.target.range", "proxy.v2.2.7.info", "proxy.v2.2.8.info")
claim("range_mode", "/components/0/affected/mode", "Указан ограниченный диапазон ranges, не all.", "derived", "Go DB содержит fixed-event для целевого пути; отсутствие fixed у другого модуля не переносится.", "db.target.range", "db.other.range")
claim("range_lower", "/components/0/affected/intervals/0", "Конкретная нижняя граница не задана.", "derived", "introduced=0 — sentinel начала истории в записи, не свидетельство отдельного выпуска v0.0.0. В профиле lower отсутствует; два сохранённых тега не доказывают всю историю самостоятельно.", "db.target.range")
claim("range_upper", "/components/0/affected/intervals/0/upper/value", "Верхняя граница v2.2.8.", "derived", "fixed=2.2.8 приведён к имени Go release v2.2.8; тег и proxy info подтверждают написание.", "db.target.range", "release.v2.2.8", "proxy.v2.2.8.info")
claim("range_exclusive", "/components/0/affected/intervals/0/upper/inclusive", "v2.2.8 исключена из затронутого интервала.", "derived", "fixed означает исправленный выпуск, а не последний затронутый. Тег указывает на исправляющий коммит.", "db.target.range", "release.v2.2.8", "fix.sha")
claim("fixed_release", "/components/0/affected/fixed_releases/0", "Исправленный выпуск — v2.2.8.", "derived", "Согласованы fixed-event, tag->commit и обновление зависимости Kubernetes; 1.15.10/1.16.8/1.17.3 являются другими продуктовыми версиями.", "db.target.range", "release.v2.2.8", "fix.sha", "kubernetes.module_bump.2", "kubernetes.module_bump.3")
claim("release_pair", None, "v2.2.7 соответствует родителю исправления, v2.2.8 — исправлению 53403b58ad1b561927d19068c655246f2db79d48.", "derived", "Сравнены object.sha двух тегов с sha/parents[0].sha commit; это не независимый аудит прежних релизов.", "release.v2.2.7", "release.v2.2.8", "fix.parent", "fix.sha")
claim("other_go_scope", None, "github.com/go-yaml/yaml — другая запись module/import path, только introduced=0 без fixed.", "stated", "affected[1] отдельно от affected[0]; профиль не присваивает этому пути исправление v2.2.8 и не переносит его отсутствие на gopkg.in/yaml.v2.", "db.other.package", "db.other.range", "db.other.symbols", "db.target.range")
for suffix, description in [("15", "Kubernetes <=v1.15.9, исправлен 1.15.10"), ("16", "Kubernetes v1.16.0–v1.16.7, исправлен 1.16.8"), ("17", "Kubernetes v1.17.0–v1.17.2, исправлен 1.17.3")]:
    claim("product_scope_" + suffix, None, description + "; это диапазон продукта, не Go-модуля.", "stated", "Сверена соответствующая группа module-attribution с body официального уведомления; в affected профиля не переносится.", "advisory.kubernetes." + suffix)
claim("inventory", None, "Raw Go DB перечисляет 9 символов целевого import path, включая Unmarshal, UnmarshalStrict и Decoder.Decode.", "stated", "Полный массив imports[0].symbols сохранён; список базы не является девятью пользовательскими API или доказательством полноты сценариев.", "db.target.symbols")
claim("symbol", "/scenarios/0/bindings/0/selector", "Выбран Unmarshal именно компонента yaml_v2.", "derived", "Имя API в Go DB и объявление func Unmarshal совпадают, принадлежность устанавливают module/import path; имя YAMLToJSON не подменяет библиотечную операцию.", "db.target.symbols", "module.fix", "api.Unmarshal")
claim("argument", "/scenarios/0/bindings/1/selector", "input — явный аргумент 0 выбранного parse.", "derived", "Сигнатура Unmarshal(in []byte,out interface{}), вызовы unmarshal(in,...) и newParser(in) связывают тот же вход; output не является входным YAML.", "api.Unmarshal", "api.unmarshal_path", "parser.input")
claim("actor", "/scenarios/0/bindings/2", "actor — один субъект вне границы доверия к содержимому YAML.", "derived", "User supplied input и отправляющие YAML пользователи задают модель контролируемого ввода. Authorized в Kubernetes не означает доверенность содержимого для общего библиотечного сценария.", "db.description", "advisory.impact", "advisory.mitigation")
claim("decoder_binding", "/coverage/known_gaps/0", "UnmarshalStrict и Decoder.Decode не включены; для Decode нельзя считать явный аргумент 0 входом YAML.", "derived", "UnmarshalStrict передаёт in в общий unmarshal, но Decode(v) разбирает dec.parser, созданный NewDecoder(r). Это отдельные пути/привязки; одинаковое правило arg0 для всех трёх было бы ошибкой.", "api.Unmarshal", "api.Decoder", "parser.input", "db.target.symbols")
claim("scanner_mechanism", "/scenarios/0/support", "Механизм — повторный обход simple_keys при поиске кандидата для токена; исправление вводит индекс.", "derived", "Удалён линейный обход стека в fetch_more_tokens, добавлены simple_keys_by_tok и операции поддержки индекса. O(1) относится к поиску, не ко всему разбору.", "scanner.before_lookup", "scanner.fixed_lookup", "fix.message", "fix.hunk.3", "fix.hunk.4", "fix.hunk.5", "fix.hunk.6", "fix.hunk.7", "fix.hunk.8", "fix.hunk.9")
claim("parser_link", "/scenarios/0/support", "Unmarshal передаёт input парсеру, который использует scanner tokens.", "derived", "unmarshal -> newParser(input) -> parse; event parsing вызывает yaml_parser_parse, peek_token обращается к yaml_parser_fetch_more_tokens. Сохранённые yaml.go/decode.go совпадают побайтно before/fix; версия parserc.go сохранена для fix, не выдаётся за отдельный before-снимок.", "api.unmarshal_path", "parser.input", "parser.events", "parser.scanner_link", "scanner.before_lookup")
claim("new_regression", "/scenarios/0/conditions/2/support", "Новый регрессионный пример конечен, содержит вложенные flow-коллекции и не требует aliases.", "derived", "Состав выражения в test.new_case состоит из повторяемых строк с вложенностью; TestLimits передаёт его непосредственно в yaml.Unmarshal. Пример используется как свидетель класса, не как единственно возможный payload или числовой порог.", "test.new_case", "test.import", "test.assertions", "test.benchmark")
claim("existing_guards", "/scenarios/0/support", "Глубинный лимит и alias-ratio guard уже были до исправления.", "stated", "В before/scannerc.go объявлен max_flow_level=10000; before/decode.go содержит alias-ratio check. Поэтому нельзя требовать их отключения для выбранного scanner-механизма только по наличию CVE.", "scanner.existing_depth_limit", "decoder.existing_alias_guard", "test.existing_cases", "test.new_case")
for i, condition in enumerate(conditions):
    claim("condition_" + condition["id"], f"/scenarios/0/conditions/{i}",
          {"reachable": "Необходим достижимый выбранный parse в возможном исполнении, не просто present и не подтверждённый executed.",
           "control": "Выбранный actor способен выбирать input именно при parse; частичное influence само по себе не доказывает этот узкий сценарий.",
           "shape": "После действующих ограничений того же пути допустим input класса yaml.scanner_pathological_nesting; interpretation=feasible."}[condition["id"]],
          "derived", condition["support"]["rationale"],
          *[r["locator"].removeprefix("fragment:") for r in condition["support"]["evidence"]])
claim("effect", "/scenarios/0/effect", "Эффект ограничен excessive_cpu_consumption внутри разбора.", "derived", "PR/commit описывают лишние затраты алгоритма; product advisory показывает DoS в определённом kube-apiserver. Последнее не переносится как гарантированная недоступность любого приложения.", "pr.mechanism", "pr.measurement", "fix.message", "advisory.impact")
claim("formula", "/scenarios/0/logic", "Формула all(reachable,control,shape) относится к одному parse/input/actor и совместимому варианту исполнения при применимой версии.", "derived", "Reach обеспечивает путь к парсеру, control — возможность выбранного субъекта подать нужные байты, feasible shape — сохранение опасного класса после ограничений. Это совместное существование свидетеля, не сумма фактов разных вызовов. Версия проверяется на уровне компонента отдельно. Для узкого потенциального алгоритмического эффекта не выведено дополнительное обязательное право, отключение штатной защиты или success-return; сильный service/budget-effect не заявляется.", "db.description", "api.unmarshal_path", "parser.input", "fix.message", "test.new_case", "test.assertions", "scanner.existing_depth_limit", "decoder.existing_alias_guard")
claim("coverage", "/coverage/mode", "Охват selected_scenarios; полный компонентный охват не заявлен.", "derived", "Выбран один API/механизм; другие API и расхождение aliasing/scanner остаются. Существование одного теста/исправления не доказывает отсутствия иных сценариев.", "db.target.symbols", "db.description", "db.references", "fix.message", "test.assertions")
claim("alias_equivalence_rejected", None, "Гипотеза: вся формулировка unbounded aliasing в Go DB эквивалентна scanner-классу.", "hypothesis", "Гипотеза не принята и не включена как необходимое условие либо объяснение полного охвата. Details базы и связанный commit/test описывают разные признаки; один конечный alias-free пример не доказывает эквивалентность всех механизмов.", "db.description", "pr.mechanism", "test.new_case", "decoder.existing_alias_guard")
claim("timing_limit_rejected", None, "Гипотеза: из одного примера можно вывести универсальный безопасный порог размера/глубины/CPU.", "hypothesis", "Не принята: опубликованный benchmark относится к конкретному измерению, а TestLimits не содержит timing assertion. В профиль не включены числовые критерии безопасности.", "pr.measurement", "test.assertions", "test.benchmark")

unresolved = []


def gap(gid, scope, pointer, statement, reason, needed, *ids):
    unresolved.append({"id": gid, "scope": scope, "profile_pointer": pointer, "statement": statement,
                       "reason": reason, "needed_evidence": needed, "evidence": evidence(*ids, report=True)})


gap("mechanism_wording", "completeness", "/coverage/known_gaps/1", "Не разрешена эквивалентность aliasing и scanner-механизма.",
    "Положительный узкий scanner-сценарий опирается на direct FIX reference, patch и test, а не на отождествление aliases. Пробел блокирует универсальное объяснение/полноту, не устраняется переименованием класса.",
    "Авторитетное уточнение Go DB/сопровождающих или исходный testcase с разбором обоих механизмов.", "db.description", "db.references", "fix.message", "test.new_case")
gap("other_apis", "completeness", "/coverage/known_gaps/0", "Не подготовлены полные самостоятельные сценарии других API.",
    "Их наличие в DB и похожий путь разбора не заменяет анализ привязок/потока. Особенно Decode получает вход через receiver.",
    "Отдельные полные формулы UnmarshalStrict/Decoder.Decode с входными привязками, а для streaming API при необходимости расширение каталога/анализатора.", "db.target.symbols", "api.Decoder", "api.Unmarshal")
gap("historical_scope", "completeness", "/coverage/known_gaps/2", "Не проверены исходники каждой исторической редакции и все случаи частичного влияния.",
    "Диапазон берётся из прямой записи Go DB; tag/commit сверка охватывает граничную пару. choose задаёт выбранный сценарий, а не необходимость полного контроля для любой эксплуатации.",
    "Для полноты — исследование иных вариантов контроля, всех API и исторических изменений в целевом диапазоне.", "db.target.range", "release.v2.2.7", "release.v2.2.8", "db.target.symbols", "db.description")
gap("threshold", "scenario", "/scenarios/0/known_gaps/0", "Нет универсальной количественной границы опасного класса.",
    "Это ограничение применимости количественных проверок, не основание удалить shape. Допускается только доказательство класса по механизму, а неизвестный размерный фильтр сам по себе не даёт FALSE/TRUE.",
    "Для числового критерия — применимые дополнительные доказательства по реализации/платформе/лимитам; текущий черновик не заявляет его.", "pr.measurement", "test.benchmark", "test.assertions")
gap("strong_runtime_effect", "completeness", "/coverage/known_gaps/3", "Service DoS и фактически накопленная стоимость при произвольном внешнем CPU-budget/kill не установлены.",
    "Выбранный эффект — потенциальная алгоритмическая работа обычного исполнения. Входное feasible не скрывает наличие runtime-защиты. Каталог не содержит YAML-specific resource-prevention criterion, и источники не дают универсальный бюджет.",
    "Если нужен более сильный сценарий: задать измеримый effect, бюджет/модель исполнения, доказательства предотвращения и соответствующие термины каталога; до этого такой сценарий не допускается.", "advisory.impact", "api.unmarshal_path", "pr.measurement")
gap("oss_fuzz_testcase", "completeness", None, "Содержимое OSS-Fuzz issue и отдельный исходный testcase отсутствуют в пригодных источниках.",
    "Два usable_for_cve_claims=false ответа показывают только доступность/redirect, не содержимое сообщения; по ним не доказывается механизм. Имеется независимый опубликованный upstream regression.",
    "Получить оригинальное содержимое issue/testcase отдельным обновлением пакета, не подменяя существующие файлы.", "db.references", "oss.redirect", "test.new_case")
gap("web_symbol_fragment", "completeness", None, "Веб-представление с тремя API не имеет собственного fragment ID в фиксированном индексе.",
    "Непосредственно прочитаны originals/go-db.html:561,567 и 577,583: разделы двух путей показывают по три API, тогда как raw DB содержит по девять symbols. Это наблюдение не используется для сужения списка или доказательства полноты. Точные локаторы сохранены в supplementary-observations.json, но не выданы за fragment-ссылки.",
    "Для машинной содержательной сверки именно HTML-наблюдения добавить фрагменты в следующую редакцию пакета; основной профиль опирается на уже индексированный raw DB.", "db.target.symbols", "db.other.symbols")

observations = {
    "purpose": "generation_notes_not_independent_verification",
    "html_symbols": [],
    "source_kind_mapping": {"release": "documentation (schema 0.1.2 has no release enum; URL/title/date/revision retained)"},
    "missing_source_revision": "Omitted in profile when sources.json revision is null; no fabricated revision/date.",
    "purl": "Optional and omitted; exact ecosystem/module identity retained.",
    "execution": "No upstream regression, benchmark, Go helper or project analysis executed in generation.",
    "admission": "No decision/gate/verification.json generated; next independent task remains required.",
}
html_lines = (ROOT / "originals/go-db.html").read_text(encoding="utf-8").splitlines()
for line in (561, 567, 577, 583):
    observations["html_symbols"].append({"path": "originals/go-db.html", "source_id": "go_db_page",
                                        "source_sha256": sources["go_db_page"]["sha256"], "line": line,
                                        "text": html_lines[line - 1], "fragment_id": None})
write("reports/generation-run/supplementary-observations.json", observations)

input_paths = [r["path"] for r in read("package-manifest.json")["files"]]
input_paths += ["package-manifest.json", "reports/generation-run/request.md", "reports/generation-run/task-prompt.md",
                metadata_path, "reports/generation-run/build_draft.py", "reports/generation-run/supplementary-observations.json"]
if (RUN / "check_generation_outputs.py").exists():
    input_paths.append("reports/generation-run/check_generation_outputs.py")
if (RUN / "run_checks.py").exists():
    input_paths.append("reports/generation-run/run_checks.py")
report = {
    "format_version": "1.0.0", "status": "draft_ready_for_review", "activation_allowed": False,
    "run": {"id": metadata["run_id"], "model": None, "model_parameters": None,
            "started_at": metadata["started_at"], "finished_at": datetime.now(timezone.utc).isoformat()},
    "inputs": [artifact(p) for p in sorted(set(input_paths))], "draft": artifact("drafts/profile.json"),
    "claims": claims, "unresolved": unresolved,
    "support_hints": [
        {"condition_pointer": "/scenarios/0/conditions/0", "representation": "expressible", "analyzer_support": "partial",
         "reason": "context/supported-go-checks.json checks go.yaml.operation_reachable, selection_plan: точный Unmarshal/arg0 и узкий main/HandlerFunc путь; произвольная достижимость, present/executed и общий граф привязок не поддержаны. HTTP — предел реализации, не обязательное CVE-условие."},
        {"condition_pointer": "/scenarios/0/conditions/1", "representation": "expressible", "analyzer_support": "partial",
         "reason": "Снимок checks go.yaml.input_control: choose для actor.untrusted и аргумента того же вызова, поддержанное происхождение из Request.Body; иные источники, Phi, мутации/escape требуют UNKNOWN. Наличие типа data_control не означает общую поддержку influence."},
        {"condition_pointer": "/scenarios/0/conditions/2", "representation": "expressible", "analyzer_support": "partial",
         "reason": "Снимок checks go.yaml.input_class_feasible: точные yaml.input/matches_class/feasible и класс, один путь/arg0 Unmarshal; действующие неизвестные фильтры остаются UNKNOWN. CPU не измеряется, определение класса helper не подтверждает. Универсальный solver совместной выполнимости/полноты отсутствует; условия разных кандидатов объединять нельзя."},
    ],
    "repair_attempt": 0,
    "next_step": "Отдельным запуском выполнить tasks/verify.md по этому пакету и черновику, перепроверив полный набор утверждений, формулу и отсутствие пропущенных обязательных условий. draft_ready_for_review означает только готовность передачи, не successful content review или допуск. Не активировать профиль; при замечаниях соблюдать максимум две попытки исправления по §2.4.",
}
write("drafts/generation-report.json", report)
print(json.dumps({"profile": report["draft"], "claims": len(claims), "unresolved": len(unresolved),
                  "inputs": len(report["inputs"]), "status": report["status"]}, ensure_ascii=False))
