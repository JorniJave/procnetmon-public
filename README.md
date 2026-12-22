# ProcNetMon

[Русский](#быстрый-старт) · [English](#quick-start)

**Windows Process Network Lab Platform:** один процесс → sniff/pktmon → MITM (rewrite, Intercept) → Web Lab (Scanner / Intruder / nmap) → sessions / MCP.

Честное позиционирование: это **не** клон Burp Pro и **не** замена Wireshark.  
Pinning **не обходим** — даём classify, SSLKEYLOG, pktmon и process-scoped захват.

> **Ответственность:** используйте ProcNetMon только в авторизованной лаборатории — с явным разрешением владельца цели для pentest и nmap. Подробнее: [`website/wiki.html#disclaimer`](website/wiki.html#disclaimer).

---

## Быстрый старт

1. Установите **Python 3.10+** и **Node.js LTS** с добавлением в PATH.
2. Клонируйте репозиторий и перейдите в его папку.

   ```bat
   git clone https://github.com/JorniJave/procnetmon.git
   cd procnetmon
   ```

3. Запустите `install_deps.bat`, затем `ProcNetMon.bat`. При первом запуске загрузчик установит зависимости Electron.
4. В окне запуска выберите порты или оставьте значения по умолчанию (API `8765`, прокси `8888`). Для захвата через pktmon запустите `ProcNetMon.bat /admin`.

Загрузчик освобождает порты `8765` и `8888`, останавливая процессы, которые их занимают. Перед запуском проверьте, что на этих портах нет нужных вам сервисов.

[Вики проекта](docs/WIKI.md) · [Сборка и развёртывание под Windows](docs/PRODUCTION.md) · [Лицензия](LICENSE.txt)

Либо вручную (legacy Tk GUI):

```bat
cd путь\к\ProcNetMon
python -m pip install -r requirements.txt
python -m pnm.legacy
```

Данные пишутся в: `C:\ProgramData\ProcNetMon\`  
(сертификаты, `rules.json`, `live.pcap`, логи, SSLKEYLOG).

---

## Quick start

ProcNetMon is a Windows desktop app for monitoring network activity by process, inspecting HTTP exchanges and packet captures, and saving monitoring sessions.

1. Install Python 3.10+ and Node.js LTS and add both to PATH.
2. Run `git clone https://github.com/JorniJave/procnetmon.git` and open the `procnetmon` folder.
3. Run `install_deps.bat`, then `ProcNetMon.bat`. The launcher installs Electron dependencies on first run.
4. Choose API and proxy ports in the launcher. The defaults are 8765 and 8888. Run `ProcNetMon.bat /admin` for pktmon capture.

Check that ports 8765 and 8888 are free before launch. The launcher stops processes listening on those ports.

[Windows packaging guide (RU)](docs/PRODUCTION.md) · [License](LICENSE.txt)

## Состав пакета

| Путь | Назначение |
|---|---|
| `ProcNetMon.bat` / `electron/` | Secure loader + UI (Electron + webview, API Client, Agent) |
| `scripts/pnm_obfuscate.mjs` | Release-обфускатор JS + `integrity.json` |
| `docs/WIKI.md` | Архитектура, loader, защита, сборка |
| `pnm/` | Python-пакет: `app` (API), `core` (MITM/net), `weblab`, `agent`, `mcp`, `legacy` |
| `python -m pnm` | FastAPI backend (`127.0.0.1:{PNM_API_PORT}`) |
| `python -m pnm.mcp` | MCP-сервер для Cursor / Claude |
| `python -m pnm.legacy` | Tk GUI (legacy) |
| `scripts/` | `ensure_deps.py`, `ensure_nmap.py` |
| `tests/` | smoke / unit |
| `packaging/` | PyInstaller spec |
| `requirements.txt` / `install_deps.bat` | зависимости |

### MCP (Cursor)

Добавьте конфигурацию в локальный файл `.cursor/mcp.json`.

```json
{ "mcpServers": { "ProcNetMon": {
  "command": "python", "args": ["-m", "pnm.mcp"],
  "env": { "PNM_API": "http://127.0.0.1:8765" }
}}}
```

Опционально: `PNM_AGENT_TOKEN`, `PNM_AUTOSTART_PROXY=0`, `PNM_MAX_PACKETS=3000`.

---

## Зависимости

Обязательные / рекомендуемые:

```
cryptography>=42
brotli>=1.1
scapy>=2.5          # live sniff (+ Npcap)
pillow>=10          # превью JPEG/WebP во вкладке HTTP
```

Опционально в системе:

- **Npcap** — live sniff NIC  
- **Wireshark** — live pipe / открытие pcap  
- **Права Админа** — pktmon

---

## Навигация GUI (6 разделов)

| Раздел | Модули |
|---|---|
| **Монитор** | запуск exe / attach PID, TCP/UDP, DNS, URL, WS-фильтр |
| **Трафик** | Пакеты, HTTP (MITM) |
| **Подмена** | Правила Rewrite |
| **Запрос** | API Client (Postman-style) |
| **Файлы** | Live watch файлов / реестра |
| **Ещё / Lab** | Web Lab (пентест, nmap), Proxy / CA, Agent, Стат, Потоки, Лог |

Кнопка **Lab** в topbar и подраздел **Web Lab** — pentest и nmap в 1–2 клика от монитора. Статус: `API · PROXY · PID · CAPTURE · LAB`.

---

## Web Lab (вкладка)

Полноценная лаборатория: **браузер внутри приложения** (WebView2) + toolkit справа.

### Панели

| Панель | Содержимое |
|---|---|
| **Браузер** | URL bar, Back/Forward, Reload, DevTools |
| **Site Info** | PHP/Java/CMS версии, headers, cookies, forms, TLS, probes |
| **Pentest** | SQLi/XSS/LFI/CORS/dir bust + findings |
| **Логи** | все события Web Lab + MITM трафик текущего хоста |
| **Nmap** | top-100 / top-1000 портов + `-sV` (нужен nmap в PATH) |
| **Справка** | TOP SQLi, XSS, LFI, OWASP, workflow |

### Кнопки под браузером

- **Анализ страницы** — fingerprint (Server, X-Powered-By, PHPSESSID, JSESSIONID, phpinfo, WP, …)
- **▶ Сканировать** — auto pentest текущего URL
- **Nmap хост** — скан IP/hostname открытой страницы

### Зависимости Web Lab

```
tkwry>=0.1.4          # Web Lab browser (WebView2 on Windows)
WebView2 Runtime      # обычно уже в Win10/11
nmap                  # опционально, вкладка Nmap
```

---

## MITM HTTPS (пошагово)

1. **MITM ON** (по умолчанию `127.0.0.1:8888`).
2. Меню / кнопка **Установить Lab CA**  
   (или: `certutil -user -addstore Root C:\ProgramData\ProcNetMon\certs\ca.cer`).
3. Клиент должен ходить через прокси:
   - галка **HTTP_PROXY в exe** при «Запустить с подслушкой», **или**
   - вручную env: `HTTP_PROXY=http://127.0.0.1:8888` и `HTTPS_PROXY=...`
4. Трафик появится во вкладке **HTTP (MITM)**.

### Ограничения MITM

- Certificate pinning / свой TLS → прокси не поможет.
- ALPN принудительно `http/1.1` (чтобы работал rewrite). Чистый HTTP/2-only → raw relay.
- Поддерживаются тела: `gzip` / `deflate` / `br` (пакет `brotli`).
- WebSocket: rewrite текстовых / JSON binary фреймов после `101`.

---

## HTTP (MITM) — важно про пары

Один обмен = один номер **`#`**:

| Dir | Куда | Пример collect.php |
|---|---|---|
| **C→S** | запрос **на сервер** | большой `d=…` (PC-data) |
| **S→C** | ответ **клиенту/игре** | `{"status":"updated","is_banned":false}` |

Это **разные тела**. Не путай их при правилах и «Отправить ответ».

Баннер над редактором пишет: `ЗАПРОС→сервер` или `ОТВЕТ→клиенту`.

### Кнопки просмотра

| Кнопка | Действие |
|---|---|
| JSON pretty | JSON / авто |
| Raw | как есть |
| Hex | дамп |
| Decode d= (collect) | form `d=` → JSON |
| **Image** | JPEG/PNG/… отчёт + превью |
| **Probe** | бинарный разбор (zlib/xor/энтропия) |
| Открыть картинку | сохранить во temp и открыть в системе |
| оригинал (до правил) | показать тело до rewrite |

### Кнопки действий

| Кнопка | Действие |
|---|---|
| **→ Правило: ОТВЕТ клиенту** | `direction=response`, тело из S→C |
| **→ Правило: ЗАПРОС на сервер** | `direction=request`, тело из C→S |
| **Collect: заменить строки…** | все string-поля внутри `d=` → твой текст, снова упаковать в `d=&r=0` |
| **Отправить ответ…** | очередь на след. N запросов **или** inject в живые сокеты; поле **Сколько ×** |
| **Отправить запрос…** | replay на origin ×N (мимо клиента) |

---

## Правила Rewrite

Файл: `C:\ProgramData\ProcNetMon\rules.json`  
Первое подходящее rewrite/drop побеждает. Пустой **Path** на response опасен (может задеть всё).

### Поля

- **direction** — `request` / `response` / `both`
- **host** / **path** / **query** / **method** — contains (query полезен для `keyname=actualGameVersion`)
- **action**:
  - `replace` — новое тело целиком (**без** HTTP-заголовков)
  - `regex` — `re.sub(pattern, value)`
  - `json` — точечные правки в «JSON-обновления», напр. `{"account.gold":999999}`
  - `status` / `delay` / `drop` / `file` / `pass`

### collect.php (запрос на сервер)

1. Выдели **C→S** `POST /apifelina/collect.php`
2. **Collect: заменить строки…** → например `https://t.me/...`
3. Создаётся правило `direction=request`, `action=replace`, value = `d=…&r=0`
4. Следующий collect от игры уйдёт уже с новыми строками (числа не трогаются)

В диалоге правила также есть:
- **Заменить все строки → URL…**
- **JSON → упаковать в d=**

> Поле «JSON-обновления» нужно **только** для `action=json`.  
> Для `replace` с телом `d=…` его можно оставить пустым (иначе раньше была ложная ошибка JSON — исправлено).

### Ответ клиенту (status / ban)

1. Выдели **S→C** с маленьким JSON  
2. **→ Правило: ОТВЕТ клиенту**  
3. Прави value, например `{"status":"updated","is_banned":false}`

---

## Ручная отправка (очередь / inject / replay)

### Отправить ответ

- **очередь** — следующие N совпадающих запросов (host/path/method) получат твой ответ **без** origin (надёжнее).
- **сейчас в живые сокеты** — сразу во все открытые MITM-клиенты (даже без запроса; клиент может не ждать — best-effort).

### Отправить запрос

Replay на origin ×N. Нужен Host/Path из выделенной строки.

---

## Картинки и бинарники

- `Content-Type: image/jpeg` и тело `ÿØÿà…` = это **JPEG** (байты `FF D8 FF`), не «кракозябры».  
  → превью справа / **Image** / **Открыть картинку**.
- `application/octet-stream` (например `Server: bgtp`) → **Probe**: энтропия, zlib/gzip/br, base64/hex, XOR.  
  **AES/ChaCha без ключа не расшифровывается** — нужен ключ из клиента (Frida / IL2CPP).

---

## Запуск процесса с подслушкой

1. Укажи `.exe`, args, cwd  
2. Галки: дочерние / **MITM + HTTP_PROXY** / sniff / SSLKEYLOG / pktmon  
3. ▶ Запустить  

Процесс стартует уже с `HTTP_PROXY` / `HTTPS_PROXY` / `SSLKEYLOGFILE` (если галки включены).  
Без галки MITM прокси в игру **не** подставляется.

---

## Wireshark / pcap / SSLKEYLOG

- **Wireshark live** — pipe LINKTYPE_RAW (в т.ч. plaintext MITM)  
- **Открыть в WS** — `live.pcap` / pktmon pcapng  
- SSLKEYLOG: `C:\ProgramData\ProcNetMon\sslkeys.log`  
  → Wireshark → Preferences → Protocols → TLS → Pre-Master-Secret log file

### Display filter (встроенный)

```
http
tls
dns
ip.addr==1.2.3.4
tcp.port==443
udp.port==53
http.host==example.com
contains "token"
frame.len>100
http and ip.addr==1.2.3.4
```

---

## Что видно из какого источника

| Источник | Видно |
|---|---|
| Таблица сокетов | IP:порт, state, DNS, PID, путь |
| live sniff (Npcap) | IP/TCP/UDP/DNS/TLS SNI |
| pktmon (Admin) | pcapng процесса |
| MITM + Lab CA | тела HTTP/HTTPS + rewrite |
| SSLKEYLOGFILE | ключи для нативного TLS в Wireshark |

---

## Типичные грабли

1. **Правило на response, а смотрел request (collect)** → клиент получил не то / «отправилось не туда».  
   Смотри Dir и баннер роли.
2. **Host = IP** в правиле → MITM обычно видит имя (`sofront.ru`), не IP.
3. **Пустой Path** на response → матчит слишком много.
4. Один path, разные query (`actualGameVersion`) → заполни поле **Query**.
5. Правила действуют на **следующие** сообщения, не на уже записанные строки лога.
6. Pinning / игнор прокси → MITM пустой; остаются IP/pcap/SSLKEYLOG.

---

## Горячие клавиши / копирование

Ctrl+A / Ctrl+C работают и на русской раскладке (Win32 clipboard).  
ПКМ по таблицам — копировать ячейку / IP / порт / URL / filter.

---

## Лицензия / назначение

Только для **своих** лабораторных тестов и отладки ПО, которым вы имеете право управлять.  
Не для обхода защит чужих сервисов и не для вредоносного трафика.
