(() => {
  function resolveApiBase(raw, origin = window.location.origin) {
    const trimmed = String(raw ?? "").trim();
    if (!trimmed) return "";
    try {
      const parsed = new URL(trimmed, origin);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
      if (parsed.origin !== origin) return "";
      const path = parsed.pathname.replace(/\/+$/, "");
      return path ? parsed.origin + path : "";
    } catch {
      return "";
    }
  }

  const params = new URLSearchParams(window.location.search);
  const apiBase = resolveApiBase(params.get("api"));
  const isEmbed = params.get("embed") === "1";
  const isWasmMode = window.UCP_WASM_MODE === true || params.get("wasm") === "1";
  const wasmURL = window.UCP_WASM_URL || "./ucp-deal-hunter.wasm";
  const sessionID = "dh-" + Math.random().toString(36).slice(2, 10);

  const sampleName = "ucp-deal-hunter";
  const parentOrigin = window.location.origin;

  function postHostStatus(status, message, llmMode) {
    if (!isEmbed || !window.parent || window.parent === window) return;
    window.parent.postMessage(
      {
        type: "ucp-ap2-demo-status",
        sample: sampleName,
        status,
        message,
        llm_mode: llmMode,
      },
      parentOrigin
    );
  }

  if (isEmbed) {
    document.body.classList.add("is-embed");
    const postHeight = () => {
      window.parent.postMessage(
        { type: "ucp-ap2-demo-resize", sample: sampleName, height: document.documentElement.scrollHeight },
        parentOrigin
      );
    };
    window.addEventListener("load", postHeight);
    new ResizeObserver(postHeight).observe(document.body);
  }

  const $ = (id) => document.getElementById(id);
  const callWasm = async (path, opts) => {
    const bridge = window.ucpWasmBridge;
    if (!bridge) throw new Error("WASM runtime not ready");
    const body = opts && opts.body ? JSON.parse(opts.body) : {};
    let raw;
    switch (path) {
      case "/api/state": raw = await bridge.getState(); break;
      case "/api/chat": raw = await bridge.chat(body.message || ""); break;
      case "/api/budget": raw = await bridge.updateBudget(JSON.stringify(body)); break;
      case "/api/discover": raw = await bridge.discover(); break;
      case "/api/reset": raw = await bridge.reset(); break;
      default: throw new Error(`Unsupported WASM route: ${path}`);
    }
    return JSON.parse(raw);
  };
  const api = (path, opts) => {
    if (isWasmMode) return callWasm(path, opts);
    return fetch(apiBase + path, {
      headers: { "Content-Type": "application/json" },
      ...opts,
    }).then(async (res) => {
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      return data;
    });
  };

  const usd = (cents) => "$" + (Number(cents || 0) / 100).toFixed(2);
  const esc = (s) =>
    String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  const md = (s) => esc(s).replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>").replace(/`([^`]+)`/g, "<code>$1</code>");

  let activeES = null;
  let activeConnError = null;

  function setTextIfChanged(el, text) {
    if (!el) return false;
    const next = String(text ?? "");
    if (el.textContent === next) return false;
    el.textContent = next;
    return true;
  }

  function announceStatus(msg, priority = "polite") {
    const text = String(msg ?? "").trim();
    const isAssertive = priority === "assertive" || priority === "alert";
    const el = $(isAssertive ? "alert-region" : "status-region");
    if (!el) return;
    if (!text) {
      el.textContent = "";
      return;
    }
    if (el.textContent === text) {
      el.textContent = "";
      requestAnimationFrame(() => {
        el.textContent = text;
      });
    } else {
      el.textContent = text;
    }
  }

  function setConnectionStatus(text, { isError = false } = {}) {
    const changed = setTextIfChanged($("conn-label"), text);
    if (isError) {
      if (changed || activeConnError !== text) {
        activeConnError = text;
        announceStatus(text, "assertive");
      }
    } else if (activeConnError) {
      const alertEl = $("alert-region");
      if (alertEl && alertEl.textContent === activeConnError) {
        alertEl.textContent = "";
      }
      activeConnError = null;
    }
  }

  function highlightMerchant(id) {
    const target = String(id ?? "");
    let el = null;
    for (const node of document.querySelectorAll(".merchant-tile")) {
      if (node.dataset.id === target) {
        el = node;
        break;
      }
    }
    if (!el) return;
    el.classList.add("is-active");
    setTimeout(() => el.classList.remove("is-active"), 1000);
  }

  function appendEvent(ev) {
    if (ev.kind === "reset") {
      $("timeline").innerHTML = "";
      return;
    }
    const row = document.createElement("div");
    row.className = `ev-row is-${ev.status || "ok"}`;
    const protoKey = String(ev.protocol || "").toLowerCase();
    const proto = document.createElement("span");
    proto.className = `ev-proto p-${protoKey}`;
    proto.textContent = ev.protocol || "EVENT";
    const summary = document.createElement("span");
    summary.textContent = ev.summary || ev.kind;
    const route = document.createElement("span");
    route.className = "ev-route";
    route.textContent = `${ev.from} → ${ev.to}`;
    row.append(proto, summary, route);
    const timeline = $("timeline");
    timeline.prepend(row);
    while (timeline.children.length > 80) timeline.lastChild.remove();
    highlightMerchant(ev.to);
    highlightMerchant(ev.from);
  }

  function connectSSE() {
    if (activeES) activeES.close();
    const es = new EventSource(apiBase + "/api/events");
    activeES = es;
    es.onopen = () => {
      $("conn-dot").classList.add("is-live");
      setConnectionStatus("Live SSE Connected");
    };
    es.onmessage = (msg) => {
      try {
        appendEvent(JSON.parse(msg.data));
      } catch {
        // ignore malformed event frames
      }
    };
    es.onerror = () => {
      $("conn-dot").classList.remove("is-live");
      setConnectionStatus("Reconnecting SSE…", { isError: true });
    };
  }

  function appendChat(role, text, toolTrace) {
    const log = $("chat-log");
    const div = document.createElement("div");
    div.className = `msg msg-${role}`;
    const label = document.createElement("small");
    label.textContent = role === "user" ? "YOU" : "UCP DEAL HUNTER";
    const p = document.createElement("p");
    p.innerHTML = md(text);
    div.append(label, p);
    if (Array.isArray(toolTrace) && toolTrace.length > 0) {
      const strip = document.createElement("div");
      strip.className = "tool-strip";
      const seen = new Set();
      for (const t of toolTrace) {
        if (t.status === "done" && !seen.has(t.name)) {
          seen.add(t.name);
          const pill = document.createElement("span");
          pill.className = "tool-pill";
          pill.textContent = `✓ ${t.name}`;
          strip.appendChild(pill);
        }
      }
      if (strip.children.length) div.appendChild(strip);
    }
    log.appendChild(div);
    log.scrollTop = log.scrollHeight;
  }

  function renderMerchants(merchants) {
    const grid = $("merchant-grid");
    grid.innerHTML = (merchants || [])
      .map((m) => {
        const caps = (m.negotiated_capabilities || [])
          .map((c) => `<span class="cap-chip">${esc(c.replace("dev.ucp.shopping.", ""))}</span>`)
          .join("");
        return `<div class="merchant-tile ${m.discovered ? "is-discovered" : ""}" data-id="${esc(m.id)}">
          <span class="tx-badge">${esc(String(m.transport ?? "").toUpperCase())}${m.discovered ? " · VERIFIED" : ""}</span>
          <strong>${esc(m.name)}</strong>
          <p>${esc(m.description)}</p>
          <div class="cap-chips">${caps || '<span class="cap-chip">not yet discovered</span>'}</div>
        </div>`;
      })
      .join("");
  }

  function renderComparison(comp) {
    const root = $("matrix-root");
    if (!comp || !Array.isArray(comp.items) || comp.items.length === 0) {
      root.className = "empty-state";
      root.innerHTML = "Click <strong>Compare Deals</strong> to query MCP, A2A, and Reverse-Proxy REST concurrently and calculate optimal split-cart savings.";
      return;
    }
    root.className = "";
    const rows = comp.items
      .map((it) => {
        const offersText = (it.offers || [])
          .map((o) => {
            const label = `${esc(o.merchant_name)}: ${esc(o.final_text)}${o.notes ? ` (${esc(o.notes)})` : ""}`;
            return o.is_winner ? `<span class="win-pill">★ ${label}</span>` : `<span>${label}</span>`;
          })
          .join("<br/>");
        return `<tr>
          <td><strong>${esc(it.title)}</strong><br/><code style="font-size:9px;color:#565c52">${esc(it.sku)}</code></td>
          <td>${offersText}</td>
          <td><span class="win-pill">${esc(it.winner_name)} (${esc(it.winner_transport.toUpperCase())})</span></td>
          <td><strong>${esc(it.best_text)}</strong></td>
        </tr>`;
      })
      .join("");
    root.innerHTML = `
      <div class="savings-banner">
        <span>Optimal Split (${esc(comp.merchant_leg_count)} merchants): <strong>${esc(comp.split_total_text)}</strong></span>
        <span>Save <strong>${esc(comp.savings_text)}</strong> vs. ${esc(comp.single_best_name)} (${esc(comp.single_best_text)})</span>
      </div>
      <table class="matrix-table">
        <thead><tr><th>Item</th><th>All Live Quotes</th><th>Winner</th><th>Best</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>`;
  }

  function renderOrders(orders, webhooks) {
    const root = $("orders-root");
    if ((!orders || orders.length === 0) && (!webhooks || webhooks.length === 0)) {
      root.className = "empty-state";
      root.textContent = "Execute a split checkout to inspect multi-merchant receipts and verified RFC 9421 order webhooks.";
      return;
    }
    root.className = "";
    const orderHTML = (orders || [])
      .map((o) => {
        const badge = o.status === "settled"
          ? `<span class="badge badge-ok">SETTLED · ${esc(o.transport.toUpperCase())}</span>`
          : `<span class="badge badge-err">BUDGET BLOCKED</span>`;
        const extra = o.status === "settled"
          ? `Order <code>${esc(o.order_id)}</code> · Checkout &amp; Payment Receipts signed`
          : esc(o.reason || "Shared CP budget exceeded");
        return `<div class="sub-card">
          <div class="sub-card-head"><strong>${esc(o.merchant_name)} — ${esc(o.total_text)}</strong>${badge}</div>
          <div style="font-size:11px;color:#565c52">${esc(o.items_summary)}</div>
          <div style="font-size:10px;color:#5b6157;margin-top:4px">${extra}</div>
        </div>`;
      })
      .join("");
    const whHTML = (webhooks || [])
      .map(
        (w) => `<div class="sub-card">
          <div class="sub-card-head"><strong>${esc(w.event_type)} · ${esc(w.order_id)}</strong><span class="badge badge-ok">RFC 9421 VERIFIED</span></div>
          <div style="font:10px var(--mono);color:#565c52">merchant=${esc(w.merchant_id)} · event_id=${esc(w.event_id)}</div>
        </div>`
      )
      .join("");
    root.innerHTML = `
      <h4 style="margin:0 0 8px;font:600 12px var(--display)">Multi-Merchant Orders (${(orders || []).length})</h4>
      ${orderHTML || '<div class="empty-state">No orders yet.</div>'}
      <h4 style="margin:14px 0 8px;font:600 12px var(--display)">Inbound RFC 9421 Webhooks (${(webhooks || []).length})</h4>
      ${whHTML || '<div class="empty-state">No webhooks received yet.</div>'}`;
  }

  function renderState(next) {
    if (!next) return;
    setTextIfChanged($("llm-chip"), `LLM: ${next.llm_mode || "mock"}`);
    const b = next.budget || {};
    const limitText = b.limit_text || usd(b.limit_cents);
    const spentText = b.spent_text || "$0.00";
    $("budget-slider").value = b.limit_cents || 16000;
    setTextIfChanged($("budget-limit"), limitText);
    setTextIfChanged($("budget-spent"), spentText);
    setTextIfChanged($("budget-badge"), `${b.remaining_text || usd(b.limit_cents)} left`);
    const pct = b.limit_cents > 0 ? Math.min(100, Math.round(((b.spent_cents || 0) / b.limit_cents) * 100)) : 0;
    $("budget-fill").style.width = `${pct}%`;
    const meter = $("budget-meter") || document.querySelector(".meter-track");
    if (meter) {
      meter.setAttribute("aria-valuenow", String(pct));
      meter.setAttribute("aria-valuetext", `${spentText} of ${limitText} spent (${pct}%)`);
    }
    $("toggle-promo").checked = !!b.apply_promo;
    $("toggle-loyalty").checked = !!b.apply_loyalty;

    renderMerchants(next.merchants);
    renderComparison(next.comparison);
    renderOrders(next.orders, next.webhooks);
  }

  const tabs = [...document.querySelectorAll(".tab")];
  const tabPanels = [...document.querySelectorAll(".tab-panel")];

  function activateTab(name) {
    tabs.forEach((b) => {
      const active = b.dataset.tab === name;
      b.classList.toggle("is-active", active);
      b.setAttribute("aria-selected", String(active));
      b.tabIndex = active ? 0 : -1;
    });
    tabPanels.forEach((p) => {
      const active = p.id === `tab-${name}`;
      p.classList.toggle("is-active", active);
      p.hidden = !active;
    });
  }

  tabs.forEach((btn, currentIndex) => {
    btn.addEventListener("click", () => activateTab(btn.dataset.tab));
    btn.addEventListener("keydown", (event) => {
      if (event.altKey || event.ctrlKey || event.metaKey) return;
      const nextIndex = event.key === "ArrowRight"
        ? (currentIndex + 1) % tabs.length
        : event.key === "ArrowLeft"
          ? (currentIndex - 1 + tabs.length) % tabs.length
          : event.key === "Home"
            ? 0
            : event.key === "End"
              ? tabs.length - 1
              : -1;
      if (nextIndex < 0) return;
      event.preventDefault();
      tabs[nextIndex].focus();
      activateTab(tabs[nextIndex].dataset.tab);
    });
  });

  const initialChatHTML = $("chat-log") ? $("chat-log").innerHTML : "";
  let controlsDisabled = false;
  let chatInFlight = false;

  function setPromptChipsDisabled(disabled) {
    document.querySelectorAll(".prompt-chip").forEach((chip) => {
      chip.disabled = disabled;
    });
  }

  function setControlsDisabled(disabled) {
    controlsDisabled = disabled;
    const selectors = [
      "#chat-input",
      "#chat-submit",
      ".prompt-chip",
      "#budget-slider",
      "#toggle-promo",
      "#toggle-loyalty",
      "#btn-discover",
      "#btn-reset",
    ];
    for (const selector of selectors) {
      document.querySelectorAll(selector).forEach((el) => {
        el.disabled = disabled;
      });
    }
  }

  async function sendChat(text) {
    if (controlsDisabled || chatInFlight) return;
    chatInFlight = true;
    appendChat("user", text);
    $("chat-submit").disabled = true;
    setPromptChipsDisabled(true);
    try {
      const resp = await api("/api/chat", {
        method: "POST",
        body: JSON.stringify({ session_id: sessionID, message: text }),
      });
      appendChat("agent", resp.reply || "(done)", resp.tool_trace);
      renderState(resp.state);
      if (text.toLowerCase().includes("checkout") || text.toLowerCase().includes("split")) {
        activateTab("orders");
      } else if (text.toLowerCase().includes("compare")) {
        activateTab("matrix");
      }
    } catch (err) {
      appendChat("agent", `Error: ${err.message}`);
    } finally {
      chatInFlight = false;
      $("chat-submit").disabled = controlsDisabled;
      setPromptChipsDisabled(controlsDisabled);
    }
  }

  $("chat-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const input = $("chat-input");
    const text = input.value.trim();
    if (!text) return;
    input.value = "";
    sendChat(text);
  });
  document.querySelectorAll(".prompt-chip").forEach((c) => c.addEventListener("click", () => sendChat(c.dataset.prompt)));

  const pushBudget = async () => {
    try {
      const next = await api("/api/budget", {
        method: "POST",
        body: JSON.stringify({
          limit_cents: Number($("budget-slider").value),
          apply_promo: $("toggle-promo").checked,
          apply_loyalty: $("toggle-loyalty").checked,
        }),
      });
      renderState(next);
    } catch (err) {
      appendChat("agent", `Budget update error: ${err.message}`);
      announceStatus(`Budget update error: ${err.message}`, "assertive");
    }
  };
  $("budget-slider").addEventListener("input", (e) => {
    $("budget-limit").textContent = usd(e.target.value);
  });
  $("budget-slider").addEventListener("change", pushBudget);
  $("toggle-promo").addEventListener("change", pushBudget);
  $("toggle-loyalty").addEventListener("change", pushBudget);

  $("btn-discover").addEventListener("click", async () => {
    try {
      const next = await api("/api/discover", { method: "POST" });
      renderState(next);
      const count = (next.merchants || []).filter((m) => m.discovered).length;
      announceStatus(`Discovered ${count} UCP ${count === 1 ? "merchant" : "merchants"}.`);
    } catch (err) {
      appendChat("agent", `Discovery error: ${err.message}`);
      announceStatus(`Discovery error: ${err.message}`, "assertive");
    }
  });

  async function resetSession() {
    try {
      const next = await api("/api/reset", { method: "POST" });
      $("timeline").innerHTML = "";
      if ($("chat-log")) $("chat-log").innerHTML = initialChatHTML;
      renderState(next);
      announceStatus("Session reset.");
    } catch (err) {
      appendChat("agent", `Reset error: ${err.message}`);
      announceStatus(`Reset error: ${err.message}`, "assertive");
    }
  }

  $("btn-reset").addEventListener("click", resetSession);

  if (isEmbed) {
    window.addEventListener("message", (event) => {
      if (event.origin !== window.location.origin) return;
      if (event.data && event.data.type === "ucp-ap2-demo-reset" && event.data.sample === sampleName) {
        resetSession();
      }
    });
  }

  async function fetchWasmResponse(url) {
    const res = await fetch(url);
    if (!res.ok) {
      throw new Error(`Failed to fetch WASM (HTTP ${res.status})`);
    }
    return res;
  }

  async function bootWasm() {
    setControlsDisabled(true);
    setConnectionStatus("Loading Go WASM…");
    postHostStatus("loading", "Loading Go WASM…");
    if (typeof Go === "undefined") {
      throw new Error("wasm_exec.js not loaded");
    }
    const go = new Go();
    const ready = new Promise((resolve, reject) => {
      const onReady = () => {
        window.removeEventListener("ucp-wasm-error", onError);
        resolve();
      };
      const onError = (ev) => {
        window.removeEventListener("ucp-wasm-ready", onReady);
        const msg = ev && ev.detail && ev.detail.message ? ev.detail.message : "WASM initialization failed";
        reject(new Error(msg));
      };
      window.addEventListener("ucp-wasm-ready", onReady, { once: true });
      window.addEventListener("ucp-wasm-error", onError, { once: true });
    });
    let result;
    if (WebAssembly.instantiateStreaming) {
      const res = await fetchWasmResponse(wasmURL);
      try {
        result = await WebAssembly.instantiateStreaming(res, go.importObject);
      } catch {
        const fallbackRes = await fetchWasmResponse(wasmURL);
        const buf = await fallbackRes.arrayBuffer();
        result = await WebAssembly.instantiate(buf, go.importObject);
      }
    } else {
      const res = await fetchWasmResponse(wasmURL);
      const buf = await res.arrayBuffer();
      result = await WebAssembly.instantiate(buf, go.importObject);
    }
    const runPromise = go.run(result.instance);
    if (runPromise && typeof runPromise.catch === "function") {
      runPromise.catch(() => {});
    }
    await ready;
    window.ucpWasmBridge.onEvent((raw) => {
      try {
        appendEvent(JSON.parse(raw));
      } catch {
        // ignore malformed event frames
      }
    });
    const s = await api("/api/state");
    renderState(s);
    setControlsDisabled(false);
    $("conn-dot").classList.add("is-live");
    setConnectionStatus("In-Browser Go WASM");
    postHostStatus("ready", "In-Browser Go WASM", s?.llm_mode || "wasm");
  }

  if (isWasmMode) {
    bootWasm().catch((err) => {
      setControlsDisabled(true);
      $("conn-dot").classList.remove("is-live");
      const msg = "WASM failed: " + (err && err.message ? err.message : String(err));
      setConnectionStatus(msg, { isError: true });
      postHostStatus("error", msg);
    });
  } else {
    api("/api/state")
      .then((s) => {
        renderState(s);
        connectSSE();
      })
      .catch((err) => {
        setConnectionStatus("Backend unreachable: " + err.message, { isError: true });
      });
  }
})();
