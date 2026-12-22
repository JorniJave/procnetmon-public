/** Русификация вывода Web Lab и pentest findings. */
const I18N = {
  severity: {
    critical: "критично", high: "высокий", medium: "средний", low: "низкий", info: "инфо",
  },
  category: {
    headers: "заголовки", ssl: "TLS/SSL", cookie: "cookies", disclosure: "утечка",
    methods: "HTTP методы", sensitive: "чувств. пути", dirbust: "перебор путей",
    cors: "CORS", redirect: "редирект", sqli: "SQLi", xss: "XSS", lfi: "LFI",
    connect: "соединение", secrets: "секреты", jwt: "JWT", graphql: "GraphQL",
  },
  status: {
    running: "идёт", stopping: "остановка", done: "готово", error: "ошибка", ready: "готово",
    loading: "загрузка", scanning: "сканирование", analyzing: "анализ",
    stopped: "остановлено", "load error": "ошибка загрузки", "analysis done": "анализ готов",
    "browser error": "ошибка браузера", "API error": "ошибка API", "API offline": "API недоступен",
  },
  progress: {
    crawl: "Обход", active: "Активные проверки", passive: "Пассив",
  },
  title: {
    "SQL error in response (possible SQLi)": "SQL-ошибка в ответе (возможен SQLi)",
    "SQL error on POST param": "SQL-ошибка на POST-параметре (возможен SQLi)",
    "Time-based delay (possible SQLi)": "задержка по времени (возможен SQLi)",
    "No HTML forms — probing common params (SPA)": "нет HTML-форм — пробую типичные параметры (SPA)",
    "Reflected XSS canary in response": "отражённый XSS (canary в ответе)",
    "Reflected XSS canary on POST": "отражённый XSS на POST",
    "Local file content in response": "содержимое локального файла в ответе",
    "HSTS missing": "нет заголовка HSTS",
    "CSP missing": "нет Content-Security-Policy",
    "Clickjacking: X-Frame-Options missing": "нет X-Frame-Options (clickjacking)",
    "X-Content-Type-Options missing": "нет X-Content-Type-Options",
    "Referrer-Policy missing": "нет Referrer-Policy",
    "Permissions-Policy missing": "нет Permissions-Policy",
    "Server banner disclosed": "раскрыт баннер Server",
    "X-Powered-By disclosed": "раскрыт X-Powered-By",
    "Potentially dangerous HTTP methods allowed": "разрешены опасные HTTP методы",
    "HTTP methods advertised": "объявлены HTTP методы",
    "Sensitive path reachable (403)": "чувствительный путь существует (403)",
    "Sensitive path reachable (200)": "чувствительный путь доступен (200)",
    "TLS handshake issue": "ошибка TLS handshake",
    "TLS certificate": "TLS-сертификат",
    "Certificate expires soon (<14d)": "сертификат скоро истекает (<14 дней)",
    "Connection failed": "ошибка соединения",
    "Cookie without HttpOnly": "cookie без HttpOnly",
    "HTTPS cookie without Secure flag": "HTTPS cookie без Secure",
    "Possible debug/error leak in response": "возможная утечка debug/ошибки",
    "Discovered path": "найден путь",
    "Protected path exists": "защищённый путь существует",
    "CORS: wildcard + credentials": "CORS: wildcard + credentials",
    "CORS reflects arbitrary Origin": "CORS отражает произвольный Origin",
    "Open redirect": "открытый редирект",
    "Open redirect (client-side/meta?)": "открытый редирект (client-side/meta?)",
  },
  evidence: [
    [/certificate verify failed/i, "ошибка проверки TLS-сертификата (снимите «Verify TLS» для self-signed)"],
    [/Missing Subject Key Identifier/i, "сертификат без Subject Key Identifier"],
    [/urlopen error/i, "ошибка HTTP-клиента"],
    [/SSL: CERTIFICATE_VERIFY_FAILED/i, "TLS: сертификат не прошёл проверку"],
  ],
  ui: {
    expand_all: "Развернуть все", collapse_all: "Свернуть все",
    export_json: "Экспорт JSON", export_html: "Экспорт HTML",
    for_ai: "Снимок для AI", for_ai_hint: "Сохраняет всё видимое в ui_snapshot.txt для Cursor",
    nmap_run: "Запустить Nmap", nmap_stop: "Остановить Nmap",
    findings: "находок", scan_of: "Скан",
  },
};

function trSeverity(v) { return I18N.severity[String(v || "").toLowerCase()] || v; }
function trCategory(v) { return I18N.category[String(v || "").toLowerCase()] || v; }
function trTitle(v) { return I18N.title[v] || v; }
function trStatus(v) { return I18N.status[String(v || "").toLowerCase()] || v; }

function trProgress(v) {
  const s = String(v || "").trim();
  const m = s.match(/^(\w+)\s+(\d+)\/(\d+)$/);
  if (!m) return s;
  const phase = I18N.progress[m[1]] || m[1];
  return `${phase} ${m[2]}/${m[3]}`;
}

function trEvidence(text) {
  let out = String(text || "");
  for (const [re, msg] of I18N.evidence) out = out.replace(re, msg);
  return out;
}

function trFinding(f) {
  return {
    ...f,
    severity_ru: trSeverity(f.severity),
    category_ru: trCategory(f.category),
    title_ru: trTitle(f.title),
    evidence_ru: trEvidence(f.evidence),
  };
}
