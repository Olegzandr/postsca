# Псевдоним типа из другого пакета

В пакете `impl` у типа `Handle` есть метод `Close`. Пакет `api` экспортирует
псевдоним `type Handle = impl.Handle`. Программа объявляет `var h api.Handle`
и вызывает `h.Close()`. Счётчик в теле метода подтверждает один вызов.

В обоих случаях анализируется один и тот же код. Меняется только тип,
указанный в тестовом профиле.

| Вариант | Что проверяет тест |
| --- | --- |
| `alias` | Для `api.Handle` и `impl.Handle` анализатор возвращает `TRUE` и указывает одно и то же место вызова. |
| `distinct` | У `api.Other` есть собственный метод `Close`. Его вызов отсутствует (`FALSE`), а вызов метода `impl.Handle` подтверждён (`TRUE`). |

## Запуск

Выполните из корня репозитория в подготовленном окружении с Go и Python.

```bash
python -m unittest -v tests.test_stage2_cross_package_alias
```

Чтобы сохранить отчёты `alias.json` и `distinct.json`, выполните следующую команду.

```bash
python tests/fixtures/cross-package-alias/reproduce.py --repo . --out reports/cross-package-alias
```
