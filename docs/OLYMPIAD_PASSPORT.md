# ProcNetMon — паспорт проекта (олимпиада)

Краткий «паспорт» для жюри и устного ответа. Презентация: [`olympiad-presentation.html`](olympiad-presentation.html) (F — fullscreen, ←/→ — слайды).

## 1. Название и версия

| | |
|---|---|
| **Название** | ProcNetMon |
| **Версия** | 2.1.1 |
| **Сайт** | https://procnetmon.xyz |
| **Лицензия** | MIT |
| **Платформа** | Windows 10/11 x64 |

## 2. Одна фраза

**Windows Process Network Lab Platform:** мониторинг сети одного процесса + локальный MITM + Web Lab + учебные стенды — без претензии заменить Burp Pro или Wireshark.

## 3. Проблема → решение

| Проблема | Решение ProcNetMon |
|---|---|
| Много разрозненных окон (прокси, sniffer, браузер, сканер) | Один Electron UI + FastAPI backend |
| Нужен process-scope, а не «весь NIC» | Launch / attach PID, фильтры DNS/URL/WS |
| Учёба MITM без продакшен-атак | Lab CA, rewrite, Intercept, локальные stands |
| Доказательства для отчёта | Sessions, case-pack zip, agent snapshot / MCP |

## 4. Ключевые возможности

1. **Монитор** — запуск exe с `HTTP_PROXY` / SSLKEYLOG / sniff / pktmon; attach PID.
2. **MITM** — прокси `:8888`, Lab CA, rewrite (replace/regex/json/drop), Intercept hold, HTTP/1.1+2 path, WS после 101.
3. **Трафик** — HTTP exchanges, decode `d=`, image/probe, replay / inject ответа.
4. **Web Lab** — WebView2 браузер, fingerprint, Scanner, Intruder, nmap (bundled).
5. **API Client** — Postman-style запросы через MITM или напрямую.
6. **Sessions / case-pack** — снимок правил, PID, HTTP exchanges для отчёта.
7. **MCP / Agent** — `python -m pnm.mcp`, `agent_state.json` для Cursor.
8. **Game lab (Coin Forge)** — OPEN vs PROTECTED экономика для учебных атак.

## 5. Архитектура (30 секунд)

```
Loader (порты, integrity, force-update)
  → Electron UI
  → pnm-api (FastAPI) :8765
       → MITM :8888
       → данные в %LOCALAPPDATA%\ProcNetMon\
```

Релиз несёт **bundled** `pnm-api.exe` (+ `_internal`), nmap, npcap installer, `stands/game_lab`.

## 6. Стек

- UI: Electron 33, frameless / dock pop-out, liquid-glass loader  
- Backend: Python FastAPI, uvicorn, cryptography, scapy (Npcap)  
- Packaging: electron-builder NSIS, PyInstaller onedir  
- Update: `https://procnetmon.xyz/api/v1/latest` + SHA-256 + in-app Setup  

## 7. Что сознательно НЕ делаем

- Не обходим certificate pinning / kernel unpin  
- Не клонируем EPAN Wireshark и research-Scanner Burp  
- Не предназначены для атак без разрешения владельца цели  

## 8. Демо для жюри (чек-лист)

1. Открыть Setup / `ProcNetMon-2.1.1` → loader → **Запустить**.  
2. Статус: API · PROXY.  
3. Lab → поднять Coin Forge OPEN (`game_lab`) или echo-stand.  
4. Показать HTTP exchange + одно rewrite-правило.  
5. Сохранить session / case-pack.  
6. Устно: границы MITM (pinning) + этика.

## 9. Ссылки на артефакты

| Артефакт | Путь / URL |
|---|---|
| Презентация | `docs/olympiad-presentation.html` |
| Вики | `docs/WIKI.md` |
| Production | `docs/PRODUCTION.md` |
| Стенды | `docs/STANDS.md` |
| Download | https://procnetmon.xyz |
| Feed | https://procnetmon.xyz/api/v1/latest |

## 10. Авторы / контакты

- Сайт / support: hello@procnetmon.xyz  
- Репозиторий разработки: локально `Desktop\Programs\tools\ProcNetMon` (и Origin `procnetmon` при наличии sync)
