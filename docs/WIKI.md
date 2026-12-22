# ProcNetMon Wiki

Лабораторный toolkit: мониторинг сети **одного процесса** + MITM HTTP(S) + Web Lab + API Client.

---

## Архитектура (анализ)

```
ProcNetMon.bat (UAC)
    └─ Electron (electron/)
         ├─ Loader (secure boot)  → порты, integrity, старт API
         └─ Main UI (renderer/)   → вкладки лаборатории
              └─ HTTP 127.0.0.1:{API_PORT}
                   └─ Python FastAPI  python -m pnm
                        ├─ MITM proxy :{PROXY_PORT}
                        ├─ sniff / pktmon / rules
                        └─ ProgramData\ProcNetMon\
```

| Слой | Путь | Роль |
|---|---|---|
| Shell | `ProcNetMon.bat` | deps, free ports, npm start |
| UI host | `electron/main.cjs` | окна, spawn API, IPC, browser session |
| Secure loader | `electron/renderer/loader.html` | порты, integrity, controlled start |
| UI | `electron/renderer/*` | монитор, HTTP, rules, Web Lab, API Client |
| Backend | `pnm/app` | FastAPI routes |
| Core | `pnm/core` | MITM, sniff, evasion, pcap |
| Data | `%ProgramData%\ProcNetMon\` | certs, rules, pcap, sslkeys, **loader-settings.json** |

Порты по умолчанию: **API 8765**, **MITM 8888** (меняются в лоадере).

---

## Secure loader

Лоадер — **единственная точка запуска** backend:

1. Проверка `integrity.json` (в packaged-сборке).
2. Выбор **API** и **MITM** портов (сохраняются в `loader-settings.json`).
3. По «Запустить»: освобождение портов → `python -m pnm` → health → основное окно.
4. Закрытие приложения гасит process tree API и оба порта.

UI: компактное acrylic/vibrancy окно (Apple-like frost), стиль ink/phosphor как у основного UI.

Переменные окружения (опционально до старта):

- `PNM_API_PORT`, `PNM_PROXY_PORT`
- `PNM_REUSE_API=1` — не убивать уже живой backend
- `PNM_AUTOSTART_PROXY=0` — не поднимать MITM вместе с API

---

## Защита исходников (release)

Скрипт: `scripts/pnm_obfuscate.mjs`

```bat
cd electron
npm i -D javascript-obfuscator
cd ..
node scripts/pnm_obfuscate.mjs
powershell -File scripts\build_release.ps1
```

Что делает:

- обфускация `electron/**/*.js|cjs` (control-flow, string array, self-defending);
- `integrity.json` — SHA-256 критичных файлов, проверка в лоадере до старта UI;
- `python -m compileall pnm` — bytecode cache.

Для обычной (не obfuscated) сборки:

```bat
node scripts/write_integrity.mjs
```

> Обфускация **мутирует** исходники в `electron/`. Делайте из чистого git worktree / копии. Dev-запуск без obfuscate.

Ограничения: ASAR всё ещё можно распаковать; цель — сильно поднять стоимость реверса UI/логики, не «невзламываемость».

---

## Сборка / дистрибутив

| Артефакт | Путь |
|---|---|
| Setup | `electron/dist/ProcNetMon-Setup-2.0.0.exe` (~78.6 MB) |
| Portable | `electron/dist/ProcNetMon-Portable-2.0.0.exe` |
| Зеркало | `https://<your-panel-host>/procnetmon/` |

`scripts/build_release.ps1` → electron-builder NSIS + portable.  
На машине пользователя нужен **Python в PATH** (backend).

---

## UI-модули

| Вкладка | Назначение |
|---|---|
| Монитор | launch exe/lnk, PID tree, TCP/UDP, evasion adapt |
| Пакеты | live / pcap, follow, Wireshark |
| HTTP | MITM events, decode gzip/br, image, probe, replay |
| API Client | Postman-like, repeat, via MITM / browser fetch |
| Proxy / Rules | CA, rewrite, inject |
| Web Lab | Chromium webview + pentest + nmap |
| Agent / Logs | automation hooks, app log |

Drag-drop `.exe`/`.lnk` — полноэкранный overlay; Shift = только путь.

Кастомные dropdown (`pnm-select.js`) вместо системного Windows select.

---

## MITM кратко

1. Лоадер → нужный proxy-порт → Запустить.  
2. Установить Lab CA.  
3. Клиент через `HTTP_PROXY` / галка proxy при launch / Web Lab MITM.  
4. Pinning / свой TLS — не обходится.

Данные: `%ProgramData%\ProcNetMon\` (`certs`, `rules.json`, `sslkeys.log`, `live.pcap`).

---

## Changelog wiki (недавнее)

- Secure loader: acrylic, порты, integrity gate, API только по кнопке  
- Custom selects (без OS-blue popup)  
- Drag-drop overlay; gzip/br decode; lnk → target  
- Electron kill ports 8765/8888 on start/quit  
- NSIS + portable installer; download mirror  
- Path Python fix + resolve real interpreter from Electron  

См. также: `README.md` и `docs/API_CLIENT.md`.
