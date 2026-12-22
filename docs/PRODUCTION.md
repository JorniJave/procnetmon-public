# ProcNetMon — production checklist

Краткий чеклист перед развёртыванием в лаборатории или выдачей сборки коллегам. Лабораторный инструмент — только на **своих** стендах с разрешением владельца цели.

## Платформа

| Пункт | Действие |
|---|---|
| **ОС** | Windows **10/11** x64; для pktmon / драйверов — иногда нужны права администратора |
| **Npcap** | Для live sniff — установить [Npcap](https://npcap.com/) (или bundled `tools/npcap` при первом запуске установщика) |
| **Wireshark** | Опционально — live pipe и просмотр pcap; полный Follow Stream / TLS — handoff из Трафик → Пакеты |
| **Антивирус** | Исключение на `%LOCALAPPDATA%\ProcNetMon` и папку установки при ложных срабатываниях |

## Сборка Electron (pnm-api)

| Пункт | Действие |
|---|---|
| **Без системного Python** | Релиз несёт **bundled `pnm-api`** в `resources/pnm-api/` — отдельный Python в PATH **не нужен** |
| **Dev** | Исходники: `python -m pnm` + `electron .` — только для разработки |
| **Данные** | `%LOCALAPPDATA%\ProcNetMon\` (или ProgramData): certs, `rules.json`, sessions, `case-packs/`, pcap, логи |

## Обновления (force-update + in-app install)

| Пункт | Действие |
|---|---|
| **Feed** | `https://procnetmon.xyz/api/v1/latest` → `website/latest.json` в репо |
| **Force** | `force: true` / `min_version` блокирует запуск до обновления (loader) |
| **In-app** | Кнопка обновления в **secure loader** скачивает Setup.exe с procnetmon.xyz и запускает установщик — ручной браузер не обязателен |
| **Fail-open** | Сайт недоступен / timeout / pin fail → запуск **разрешён** (см. `electron/update.cjs`) |

## Целостность (soft-warn)

| Пункт | Действие |
|---|---|
| **integrity.json** | Проверка при старте упакованного приложения (`npm run integrity` перед `dist`) |
| **Поведение** | Несовпадение хешей → **предупреждение** в loader, запуск всё равно доступен (`integrity warn`) |
| **Dev** | Неупакованный `electron .` → `dev mode`, проверка отключена |

## Порты (по умолчанию)

| Сервис | Порт | Переменная |
|---|---|---|
| FastAPI | **8765** | `PNM_API_PORT` |
| MITM proxy | **8888** | `PNM_PROXY_PORT` |
| Loader UI | настраивается в secure loader до «Запустить» | сохраняется в user settings |

Убедитесь, что порты свободны или задайте другие в loader. Фаервол: разрешить loopback для API и, при необходимости, прослушивание proxy.

## Сессии и case pack (Stage E)

| Путь | Содержимое |
|---|---|
| `sessions\*.json` | Именованные снимки: PID, monitor preset, `rules_snapshot`, заметки |
| `case-packs\*.zip` | Экспорт из UI: `notes.txt`, `rules.json`, `http/exchange_*.json`, опционально `session.json` |

HTTP: пометьте обмены кнопкой **Пометить** на вкладке HTTP, затем **Case pack** в полосе сессий.

## Перед релизом

1. `electron/package.json` **version** совпадает с `website/latest.json`
2. `notes` в latest.json отражают изменения (bundled API, auto-install update)
3. `sha256` установщика обновлён после сборки
4. Smoke: loader → API green → proxy → одна saved session → case pack zip на диске
5. README / wiki: ссылка на этот файл

## W5 — quality bar (перед merge / tag)

| Пункт | Команда |
|---|---|
| **Unit pyramid** | `python tests/run_all_unit.py` — все `tests/test_*.py` без pytest; UI Playwright-модули пропускаются |
| **MITM perf smoke** | входит в runner: `test_mitm_perf_smoke.py` (50 sequential + 20×5 concurrent, &lt; 30s) |
| **Стенды** | `python tests/run_stand_smoke.py`; при ручной проверке — `tests/stands/` (см. `docs/STANDS.md`) |

Ожидание: runner завершается с кодом **0**, в summary **Failed: 0**.

## Не входит в production pack

- Olympiad demo / passport — отдельный пакет, не поставляется в стандартной сборке.