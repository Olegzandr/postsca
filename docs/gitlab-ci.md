# Проверка приложения после SCA в GitLab CI

Ниже приведён пример интеграции PostSCA в конвейер GitLab CI/CD. В этом примере PostSCA запускается отдельной джобой после композиционного анализа и получает отчёт SCA-сканера через механизм артефактов GitLab.

Пример рассчитан на Linux Shell Runner с командами `python3.12` и `go` в `PATH`.
Для воспроизводимости используйте Go 1.26.10. Дополнительная проверка
состава исполняемого файла доступна только с этой версией Go для целевой
платформы `linux/amd64`. Для другой платформы укажите параметры реальной
сборки приложения. Остальные проверки продолжат работать.
Для первого запуска предоставьте Runner доступ к зависимостям Python и Go.
При необходимости задайте адрес корпоративного прокси Go в переменной `GOPROXY`.
Пусть задание `dependency_scanning` передаёт артефакт `reports/sca.cdx.json`
в формате CycloneDX JSON 1.6 с уязвимостями. Исходники Go-модуля находятся в
корне приложения, а PostSCA подключён как подмодуль `tools/postsca` на
фиксированном коммите. Добавьте стадию `postsca` после стадии сканирования
в существующий список `stages` и включите задание ниже.

```yaml
postsca_analyze:
  stage: postsca
  needs:
    - job: dependency_scanning
      artifacts: true
  variables:
    GIT_SUBMODULE_STRATEGY: normal
  script:
    - python3.12 -m venv .postsca-venv
    - .postsca-venv/bin/python -m pip install -r tools/postsca/requirements-review-lock.txt
    - mkdir -p reports
    - cd tools/postsca
    - >-
      "$CI_PROJECT_DIR/.postsca-venv/bin/python" -m postsca analyze
      --sca-format cyclonedx-json --sca "$CI_PROJECT_DIR/reports/sca.cdx.json"
      --profiles profiles --project "$CI_PROJECT_DIR" --package .
      --goos linux --goarch amd64 --out "$CI_PROJECT_DIR/reports/postsca.json"
  artifacts:
    when: always
    paths:
      - reports/postsca.json
    expire_in: 1 week
```

Сверьте имя задания, путь к отчёту, пакет `main` и целевую платформу с параметрами
своего приложения. При наличии нескольких команд укажите нужную, например
`--package ./cmd/server`. Отчёт SCA и проверяемые исходники должны относиться
к одному коммиту. Если сканер формирует только список зависимостей без секции
`vulnerabilities`, для проверки находок потребуется отчёт с данными об уязвимостях.

В примере используются только готовые профили. Задание сохраняет отчёт, а
решение о блокировке сборки по отдельным вердиктам остаётся за проектом.
Поскольку отчёт содержит пути к файлам и сведения о сборке, проверьте настройки
доступа к артефактам.
