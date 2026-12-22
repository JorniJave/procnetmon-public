"""Runtime caps — keep RSS bounded under long captures."""
from __future__ import annotations

import os

MAX_PACKETS = int(os.environ.get("PNM_MAX_PACKETS", "3000"))
MAX_HTTP_EVENTS = int(os.environ.get("PNM_MAX_HTTP", "2000"))
MAX_PROXY_EVENTS = int(os.environ.get("PNM_MAX_PROXY_EVENTS", "1500"))
MAX_WATCH_EVENTS = int(os.environ.get("PNM_MAX_WATCH", "2000"))
MAX_APP_LOGS = int(os.environ.get("PNM_MAX_LOGS", "800"))
MAX_AGENT_LOG = int(os.environ.get("PNM_MAX_AGENT_LOG", "200"))
MAX_PAYLOAD_TEXT = int(os.environ.get("PNM_MAX_PAYLOAD_TEXT", "262144"))
MAX_RAW_STORE = int(os.environ.get("PNM_MAX_RAW_STORE", "2097152"))  # bytes kept per event (gzip needs full body)
PROXY_EVENT_PAYLOAD = int(os.environ.get("PNM_PROXY_EVENT_PAYLOAD", "2000000"))
UI_TABLE_LIMIT = int(os.environ.get("PNM_UI_TABLE_LIMIT", "400"))
