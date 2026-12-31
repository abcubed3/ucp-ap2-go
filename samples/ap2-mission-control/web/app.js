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
  const isWasmMode = window.AP2_WASM_MODE === true || params.get("wasm") === "1";
  const wasmURL = window.AP2_WASM_URL || "./ap2-mission-control.wasm";
  const sessionID = "mc-" + Math.random().toString(36).slice(2, 10);

  const sampleName = "ap2-mission-control";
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
    const bridge = window.ap2WasmBridge;
    if (!bridge) throw new Error("WASM runtime not ready");
    const body = opts && opts.body ? JSON.parse(opts.body) : {};
    let raw;
    switch (path) {
      case "/api/state": raw = await bridge.getState(); break;
      case "/api/chat": raw = await bridge.chat(body.message || ""); break;
      case "/api/wallet": raw = await bridge.updateWallet(JSON.stringify(body)); break;
      case "/api/chaos": raw = await bridge.updateChaos(JSON.stringify(body)); break;
      case "/api/otp": raw = await bridge.submitOTP(body.code || ""); break;
      case "/api/replay": raw = await bridge.replay(); break;
      case "/api/dispute": raw = await bridge.dispute(); break;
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
  let state = null;
  let activeEventSource = null;
  let lastReplayBlocked = 0;
  let lastPendingOtpKey = null;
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

  function highlightRole(role) {
    const map = {
      wallet: "wallet",
      agent: "agent",
      merchant: "merchant",
      cp: "cp",
      processor: "processor",
      verifier: "processor",
      auditor: "processor",
    };
    const key = map[role];
    if (!key) return;
    const node = document.querySelector(`.role-node[data-role="${key}"]`);
    if (!node) return;
    node.classList.add("is-active");
    setTimeout(() => node.classList.remove("is-active"), 1100);
  }

  function appendEvent(ev) {
    if (ev.kind === "reset") {
      $("timeline").innerHTML = "";
      $("event-detail").classList.add("hidden");
      return;
    }
    const row = document.createElement("button");
    row.type = "button";
    row.className = `ev-row is-${ev.status || "ok"}`;
    row.setAttribute("aria-controls", "event-detail");
    row.setAttribute("aria-pressed", "false");
    const proto = document.createElement("span");
    proto.className = "ev-proto";
    proto.textContent = ev.protocol || "EVENT";
    const summary = document.createElement("span");
    summary.textContent = ev.summary || ev.kind;
    const route = document.createElement("span");
    route.className = "ev-route";
    route.textContent = `${ev.from} → ${ev.to}`;
    row.append(proto, summary, route);
    row.addEventListener("click", () => {
      const timeline = $("timeline");
      timeline.querySelectorAll('.ev-row[aria-pressed="true"]').forEach((el) => {
        el.setAttribute("aria-pressed", "false");
      });
      row.setAttribute("aria-pressed", "true");
      const box = $("event-detail");
      box.classList.remove("hidden");
      box.textContent = JSON.stringify(ev, null, 2);
    });
    const timeline = $("timeline");
    timeline.prepend(row);
    while (timeline.children.length > 80) timeline.lastChild.remove();
    highlightRole(ev.from);
    highlightRole(ev.to);
  }

  function connectSSE() {
    if (activeEventSource) activeEventSource.close();
    const es = new EventSource(apiBase + "/api/events");
    activeEventSource = es;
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

  function escapeHTML(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatInlineMarkdown(s) {
    return escapeHTML(s)
      .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
      .replace(/`([^`]+)`/g, "<code>$1</code>");
  }

  function appendChat(role, text, toolTrace) {
    const log = $("chat-log");
    const div = document.createElement("div");
    div.className = `msg msg-${role}`;
    const label = document.createElement("small");
    label.textContent = role === "user" ? "YOU" : "AP2 SHOPPING AGENT";
    const p = document.createElement("p");
    p.innerHTML = formatInlineMarkdown(text);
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

  function renderState(next) {
    state = next;
    if (!next) return;
    setTextIfChanged($("llm-chip"), `LLM: ${next.llm_mode || "mock"}`);

    const w = next.wallet || {};
    $("budget-slider").value = w.budget_cents || 20000;
    setTextIfChanged($("budget-value"), usd(w.budget_cents || 20000));
    const mode = w.mode || "autonomous";
    document.querySelectorAll(".mode-btn").forEach((btn) => {
      const active = btn.dataset.mode === mode;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-pressed", String(active));
    });
    const db = $("delegation-badge");
    const isDelegated = Boolean(w.delegated && w.delegation_verified);
    const nextBadgeClass = isDelegated ? "badge badge-ok" : "badge";
    const nextBadgeText = isDelegated
      ? (w.mode === "direct" ? "Direct Ready" : "DPC Delegated")
      : "Not Delegated";
    if (db.className !== nextBadgeClass) {
      db.className = nextBadgeClass;
    }
    setTextIfChanged(db, nextBadgeText);

    const c = next.chaos || {};
    $("chaos-overbudget").checked = !!c.over_budget;
    $("chaos-tamper").checked = !!c.tamper_price;
    $("chaos-otp").checked = !!c.require_otp;
    const replayBlocked = Number(next.replay_blocked || 0);
    setTextIfChanged($("replay-count"), replayBlocked > 0 ? `(${replayBlocked} blocked)` : "");
    if (replayBlocked !== lastReplayBlocked) {
      lastReplayBlocked = replayBlocked;
      setTextIfChanged(
        $("replay-status"),
        replayBlocked > 0
          ? `${replayBlocked} replay ${replayBlocked === 1 ? "attempt" : "attempts"} blocked.`
          : ""
      );
    }

    const otpCard = $("otp-card");
    if (next.pending_otp) {
      const amountText = next.pending_otp.amount_text || "";
      const otpKey = `${next.pending_otp.id || ""}|${amountText}`;
      otpCard.classList.remove("hidden");
      setTextIfChanged($("otp-amount"), amountText);
      if (otpKey !== lastPendingOtpKey) {
        lastPendingOtpKey = otpKey;
        announceStatus(
          amountText
            ? `Step-up verification required: Enter 6-digit OTP to release ${amountText}.`
            : "Step-up verification required: Enter 6-digit OTP.",
          "assertive"
        );
      }
    } else {
      otpCard.classList.add("hidden");
      if (lastPendingOtpKey !== null) {
        lastPendingOtpKey = null;
        setTextIfChanged($("otp-amount"), "");
      }
    }

    renderPrivacy(next.privacy);
    renderArtifacts(next.artifacts);
    renderDispute(next.dispute);
  }

  function renderPrivacy(pm) {
    const root = $("privacy-root");
    if (!pm || !Array.isArray(pm.rows)) {
      root.className = "empty-state";
      root.innerHTML = "Complete a purchase to inspect real selective-disclosure redactions across Wallet, Merchant, and Processor.";
      return;
    }
    root.className = "";
    const rowsHTML = pm.rows
      .map((r) => {
        const fmt = (val) =>
          typeof val === "string" && val.includes('{"..."') ? `<span class="redacted-pill">${escapeHTML(val)}</span>` : escapeHTML(val);
        return `<tr>
          <td><strong>${escapeHTML(r.field)}</strong></td>
          <td>${fmt(r.wallet)}</td>
          <td>${fmt(r.merchant)}</td>
          <td>${fmt(r.processor)}</td>
        </tr>`;
      })
      .join("");
    root.innerHTML = `
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px">
        <span class="badge ${pm.redacted_merchant_hidden ? "badge-ok" : "badge-warn"}">Hidden Merchant Redacted: ${escapeHTML(pm.redacted_merchant_hidden)}</span>
        <span class="badge ${pm.unused_instrument_hidden ? "badge-ok" : "badge-warn"}">Unused Card Redacted: ${escapeHTML(pm.unused_instrument_hidden)}</span>
        <span class="badge">Checkout Digests: ${escapeHTML(pm.checkout_digest_count)}</span>
        <span class="badge">Payment Digests: ${escapeHTML(pm.payment_digest_count)}</span>
      </div>
      <table class="matrix-table">
        <thead><tr><th>Claim</th><th>User Wallet</th><th>Merchant Sees</th><th>Processor Sees</th></tr></thead>
        <tbody>${rowsHTML}</tbody>
      </table>`;
  }

  function renderArtifacts(a) {
    const root = $("artifacts-root");
    if (!a) {
      root.className = "empty-state";
      root.textContent = "No mandates or receipts emitted yet. Run a checkout flow to inspect decoded dSD-JWT hops and signatures.";
      return;
    }
    root.className = "";
    const blocks = [];
    const addBlock = (title, badge, obj) => {
      if (!obj) return;
      blocks.push(`<div class="artifact-block"><h4><span>${escapeHTML(title)}</span><span class="badge badge-ok">${escapeHTML(badge)}</span></h4><pre>${escapeHTML(JSON.stringify(obj, null, 2))}</pre></div>`);
    };
    if (a.error_message) {
      blocks.push(`<div class="artifact-block"><h4><span>Status: ${escapeHTML(a.status)}</span><span class="badge badge-err">${escapeHTML(a.rejection_code || "blocked")}</span></h4><p style="margin:0">${escapeHTML(a.error_message)}</p></div>`);
    }
    if (a.decoded_checkout && a.decoded_checkout.hop_count > 0) {
      addBlock("Checkout Mandate Chain (dSD-JWT)", `${a.decoded_checkout.hop_count} hops · ${a.decoded_checkout.total_redactions} redactions`, a.decoded_checkout);
    }
    if (a.decoded_payment && a.decoded_payment.hop_count > 0) {
      addBlock("Payment Mandate Chain (dSD-JWT)", `${a.decoded_payment.hop_count} hops · ${a.decoded_payment.total_redactions} redactions`, a.decoded_payment);
    }
    if (a.decoded_checkout_receipt && a.decoded_checkout_receipt.hop_count > 0) {
      addBlock("Merchant CheckoutReceipt (JWT)", a.order_id || "signed", a.decoded_checkout_receipt);
    }
    if (a.decoded_payment_receipt && a.decoded_payment_receipt.hop_count > 0) {
      addBlock("Processor PaymentReceipt (JWT)", a.payment_id || "signed", a.decoded_payment_receipt);
    }
    if (a.rejection_receipt_jwt) {
      addBlock("Rejection Receipt", a.rejection_code || "unresolved_constraint", { jwt_preview: a.rejection_receipt_jwt.slice(0, 120) + "…", reason: a.rejection_reason });
    }
    root.innerHTML = blocks.join("") || '<div class="empty-state">No decoded artifacts available.</div>';
  }

  function renderDispute(d) {
    const root = $("dispute-root");
    if (!d) {
      root.className = "empty-state";
      root.innerHTML = "After settling a transaction, click <strong>Run 5-Step Dispute Audit</strong> to execute <code>verify.VerifyDispute</code>.";
      return;
    }
    root.className = "";
    const badge = d.passed ? `<span class="badge badge-ok">PASSED · ${escapeHTML(d.mode)}</span>` : `<span class="badge badge-err">FAILED</span>`;
    const steps = (d.steps || [])
      .map(
        (s) => `<div class="audit-step ${s.status === "ok" ? "" : "is-err"}">
          <div class="audit-num">${s.status === "ok" ? "✓" : "!"}</div>
          <div><strong>Step ${escapeHTML(s.step)}: ${escapeHTML(s.title)}</strong><div style="color:#5b6157;font-size:11px">${escapeHTML(s.detail)}</div></div>
        </div>`
      )
      .join("");
    root.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px"><strong>Normative 5-Step Audit</strong>${badge}</div>${steps}`;
  }

  const tabs = [...document.querySelectorAll(".tab")];
  const tabPanels = [...document.querySelectorAll(".tab-panel")];

  function activateTab(tabName) {
    tabs.forEach((b) => {
      const active = b.dataset.tab === tabName;
      b.classList.toggle("is-active", active);
      b.setAttribute("aria-selected", String(active));
      b.tabIndex = active ? 0 : -1;
    });
    tabPanels.forEach((p) => {
      const active = p.id === `tab-${tabName}`;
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
      ".mode-btn",
      "#budget-slider",
      "#chaos-overbudget",
      "#chaos-tamper",
      "#chaos-otp",
      "#otp-input",
      '#otp-form button[type="submit"]',
      "#btn-replay",
      "#btn-dispute",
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

  document.querySelectorAll(".prompt-chip").forEach((chip) => {
    chip.addEventListener("click", () => sendChat(chip.dataset.prompt));
  });

  document.querySelectorAll(".mode-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const next = await api("/api/wallet", {
          method: "POST",
          body: JSON.stringify({ mode: btn.dataset.mode, budget_cents: Number($("budget-slider").value) }),
        });
        renderState(next);
      } catch (err) {
        appendChat("agent", `Wallet mode error: ${err.message}`);
        announceStatus(`Wallet mode error: ${err.message}`, "assertive");
      }
    });
  });

  $("budget-slider").addEventListener("input", (e) => {
    $("budget-value").textContent = usd(e.target.value);
  });
  $("budget-slider").addEventListener("change", async (e) => {
    try {
      const next = await api("/api/wallet", {
        method: "POST",
        body: JSON.stringify({ mode: state?.wallet?.mode || "autonomous", budget_cents: Number(e.target.value) }),
      });
      renderState(next);
    } catch (err) {
      appendChat("agent", `Budget update error: ${err.message}`);
      announceStatus(`Budget update error: ${err.message}`, "assertive");
    }
  });

  const pushChaos = async () => {
    try {
      const next = await api("/api/chaos", {
        method: "POST",
        body: JSON.stringify({
          over_budget: $("chaos-overbudget").checked,
          tamper_price: $("chaos-tamper").checked,
          require_otp: $("chaos-otp").checked,
        }),
      });
      renderState(next);
    } catch (err) {
      appendChat("agent", `Chaos toggle error: ${err.message}`);
      announceStatus(`Chaos toggle error: ${err.message}`, "assertive");
    }
  };
  $("chaos-overbudget").addEventListener("change", pushChaos);
  $("chaos-tamper").addEventListener("change", pushChaos);
  $("chaos-otp").addEventListener("change", pushChaos);

  $("otp-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const code = $("otp-input").value.trim();
    $("otp-input").value = "";
    try {
      const resp = await api("/api/otp", { method: "POST", body: JSON.stringify({ code }) });
      appendChat("agent", resp.result.message);
      renderState(resp.state);
    } catch (err) {
      appendChat("agent", `OTP error: ${err.message}`);
    }
  });

  $("btn-replay").addEventListener("click", async () => {
    try {
      const resp = await api("/api/replay", { method: "POST" });
      appendChat("agent", `**Replay Attack Test:** blocked=\`${resp.result.blocked}\` (HTTP \`${resp.result.http_status}\`) — ${resp.result.reason}`);
      renderState(resp.state);
    } catch (err) {
      appendChat("agent", `Replay test: ${err.message}`);
    }
  });

  $("btn-dispute").addEventListener("click", async () => {
    try {
      const resp = await api("/api/dispute", { method: "POST" });
      renderState(resp.state);
      activateTab("dispute");
      announceStatus(
        resp.state?.dispute?.passed
          ? "5-step dispute audit passed."
          : "5-step dispute audit completed."
      );
    } catch (err) {
      appendChat("agent", `Dispute audit: ${err.message}`);
    }
  });

  async function resetSession() {
    try {
      const next = await api("/api/reset", { method: "POST" });
      $("timeline").innerHTML = "";
      $("event-detail").classList.add("hidden");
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
        window.removeEventListener("ap2-wasm-error", onError);
        resolve();
      };
      const onError = (ev) => {
        window.removeEventListener("ap2-wasm-ready", onReady);
        const msg = ev && ev.detail && ev.detail.message ? ev.detail.message : "WASM initialization failed";
        reject(new Error(msg));
      };
      window.addEventListener("ap2-wasm-ready", onReady, { once: true });
      window.addEventListener("ap2-wasm-error", onError, { once: true });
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
    window.ap2WasmBridge.onEvent((raw) => {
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
