/* page module — shares globals from app.js */

let packetStreamView = "ascii";
let packetStreamCache = null;

async function loadFollowStream(streamId) {
  if (streamId == null || streamId < 0) {
    $("packetStreamPanel").hidden = true;
    return;
  }
  const data = await api(`/api/packets/streams/${streamId}`);
  packetStreamCache = data;
  state.followStreamId = streamId;
  $("packetStreamPanel").hidden = false;
  $("packetStreamMeta").textContent = `tcp.stream ${data.id} · ${data.endpoint_a} ↔ ${data.endpoint_b} · ${data.packets || 0} pkts`;
  renderPacketStreamView();
}

function renderPacketStreamView() {
  const data = packetStreamCache;
  const body = $("packetStreamBody");
  if (!data || !body) return;
  const key = packetStreamView === "hex" ? "hex"
    : packetStreamView === "ascii_client" ? "ascii_client"
    : packetStreamView === "ascii_server" ? "ascii_server"
    : "ascii";
  const text = data[key] || "(empty)";
  const note = data.wireshark_note ? `\n\n— ${data.wireshark_note}` : "";
  body.textContent = text + note;
}

function wirePacketStreamTabs() {
  const tabs = $("packetStreamTabs");
  if (!tabs || tabs.dataset.wired) return;
  tabs.dataset.wired = "1";
  tabs.querySelectorAll("button[data-stream-view]").forEach((btn) => {
    btn.onclick = () => {
      packetStreamView = btn.dataset.streamView || "ascii";
      tabs.querySelectorAll("button").forEach((b) => b.classList.toggle("active", b === btn));
      renderPacketStreamView();
    };
  });
}

async function refreshPackets() {
  if ($("packetPause").checked) return;
  wirePacketStreamTabs();
  const data = await api(`/api/packets?limit=${UI_ROW_CAP}`);
  state.packets = data.packets || [];
  const filter = $("packetFilter").value.trim();
  const rows = state.packets.filter((p) => packetMatches(p, filter)).slice(-UI_ROW_CAP).reverse();
  const body = $("packetRows");
  body.innerHTML = rows.map((p) => `<tr data-id="${esc(p.packet_id)}" data-stream="${esc(String(p.tcp_stream ?? ""))}" class="${state.markedPackets.has(p.packet_id) ? "marked" : ""}"><td>${timeText(p.ts)}</td><td>${esc(p.proto)}</td><td>${esc(p.src)}:${p.sport || ""}</td><td>${esc(p.dst)}:${p.dport || ""}</td><td>${p.length || 0}</td><td>${esc(p.info)}</td></tr>`).join("");
  body.querySelectorAll("tr").forEach((row) => row.onclick = () => {
    setSelectedRow(body, row);
    state.selectedPacket = row.dataset.id;
    const p = state.packets.find((item) => item.packet_id === row.dataset.id);
    if (!p) return;
    $("packetDetails").textContent = JSON.stringify({ ...p, raw_hex: undefined }, null, 2);
    $("packetHex").textContent = p.raw_hex || "";
    const sid = p.tcp_stream;
    if (sid != null && sid !== "") {
      loadFollowStream(Number(sid)).catch(() => {});
    } else {
      $("packetStreamPanel").hidden = true;
      packetStreamCache = null;
    }
    const sameStream = state.packets.filter((x) =>
      x.proto === p.proto && (
        (x.src === p.src && x.dst === p.dst && x.sport === p.sport && x.dport === p.dport) ||
        (x.src === p.dst && x.dst === p.src && x.sport === p.dport && x.dport === p.sport)
      ) && x.payload_text
    );
    if ($("streamOut")) {
      $("streamOut").textContent = sameStream.map((x) =>
        `--- ${timeText(x.ts)} ${x.src}:${x.sport} → ${x.dst}:${x.dport} ---\n${x.payload_text}`
      ).join("\n\n") || "(empty stream)";
    }
  });
}

function packetMatches(packet, expression) {
  if (!expression) return true;
  const text = JSON.stringify(packet).toLowerCase();
  const test = (term) => {
    term = term.trim().toLowerCase();
    if (!term) return true;
    if (term.startsWith("ip.addr==")) {
      const ip = term.slice(9).trim(); return packet.src === ip || packet.dst === ip;
    }
    if (term.startsWith("tcp.port==") || term.startsWith("udp.port==")) {
      const port = Number(term.split("==")[1]); return packet.sport === port || packet.dport === port;
    }
    if (term.startsWith("tcp.stream==")) {
      const n = Number(term.split("==")[1]); return Number(packet.tcp_stream) === n;
    }
    if (term.startsWith("http.host==")) {
      const host = term.split("==")[1].trim().replace(/^["']|["']$/g, "");
      return String(packet.host || packet.http_host || "").toLowerCase().includes(host);
    }
    if (term.startsWith("tls.sni==")) {
      const sni = term.split("==")[1].trim().replace(/^["']|["']$/g, "");
      return String(packet.sni || "").toLowerCase().includes(sni);
    }
    if (term.startsWith("dns.qry.name==") || term.startsWith("dns.qry==")) {
      const q = term.split("==")[1].trim().replace(/^["']|["']$/g, "");
      return String(packet.dns_q || "").toLowerCase().includes(q);
    }
    if (term.startsWith("contains ")) {
      const value = term.slice(9).trim().replace(/^["']|["']$/g, ""); return text.includes(value);
    }
    return text.includes(term);
  };
  return expression.toLowerCase().split(/\s+or\s+/).some((part) => part.split(/\s+and\s+/).every(test));
}