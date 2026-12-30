import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";

const repoRoot = path.resolve(import.meta.dirname, "..");
const ap2SamplePath = path.join(repoRoot, "samples/ap2-mission-control/web/app.js");
const ap2SitePath = path.join(repoRoot, "sites/ap2/demo/app.js");
const ucpSamplePath = path.join(repoRoot, "samples/ucp-deal-hunter/web/app.js");
const ucpSitePath = path.join(repoRoot, "sites/ucp/demo/app.js");

function makeElement(id = "") {
  return {
    id,
    innerHTML: "",
    textContent: "",
    className: "",
    value: "",
    checked: false,
    disabled: false,
    dataset: {},
    style: {},
    children: [],
    classList: {
      add() {},
      remove() {},
      toggle() {},
    },
    addEventListener() {},
    setAttribute() {},
    getAttribute() {
      return null;
    },
    append() {},
    appendChild() {},
    prepend() {},
  };
}

async function runDashboardScript(scriptPath, { search = "", origin = "http://127.0.0.1:8080", statePayload = {} } = {}) {
  const code = fs.readFileSync(scriptPath, "utf8");
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };

  const fetchCalls = [];
  const sseCalls = [];

  class FakeEventSource {
    constructor(url) {
      this.url = url;
      sseCalls.push(url);
    }
    close() {}
  }

  const fakeFetch = async (url) => {
    fetchCalls.push(url);
    return {
      ok: true,
      status: 200,
      async json() {
        return statePayload;
      },
    };
  };

  const document = {
    body: makeElement("body"),
    documentElement: { scrollHeight: 0 },
    getElementById: getEl,
    querySelector: () => null,
    querySelectorAll: () => [],
    createElement: (tag) => makeElement(tag),
  };

  const windowObj = {
    location: { origin, search },
    parent: { postMessage() {} },
    addEventListener() {},
  };

  const sandbox = {
    window: windowObj,
    document,
    URL,
    URLSearchParams,
    EventSource: FakeEventSource,
    fetch: fakeFetch,
    ResizeObserver: class {
      observe() {}
    },
    setTimeout,
    clearTimeout,
    requestAnimationFrame: (cb) => setImmediate(cb),
    console,
  };

  vm.runInNewContext(code, sandbox, { filename: scriptPath });
  // Flush microtasks for fetch("/api/state").then(...)
  await new Promise((resolve) => setImmediate(resolve));
  await new Promise((resolve) => setImmediate(resolve));

  return { elements, fetchCalls, sseCalls };
}

test("mirrored static demo app.js files match sample dashboards byte-for-byte", () => {
  assert.equal(
    fs.readFileSync(ap2SitePath, "utf8"),
    fs.readFileSync(ap2SamplePath, "utf8"),
    "sites/ap2/demo/app.js must match samples/ap2-mission-control/web/app.js"
  );
  assert.equal(
    fs.readFileSync(ucpSitePath, "utf8"),
    fs.readFileSync(ucpSamplePath, "utf8"),
    "sites/ucp/demo/app.js must match samples/ucp-deal-hunter/web/app.js"
  );
});

for (const [label, scriptPath] of [
  ["ap2-mission-control", ap2SamplePath],
  ["ucp-deal-hunter", ucpSamplePath],
]) {
  test(`${label}: rejects cross-origin, protocol-relative, and non-HTTP(S) api query values`, async () => {
    const blockedCases = [
      "?api=http://127.0.0.1:9999/evil",
      "?api=https://attacker.example/api",
      "?api=//attacker.example/api",
      "?api=/\\attacker.example/api",
      "?api=javascript:alert(1)",
      "?api=data:text/html,hello",
      "?api=http://[::1",
    ];

    for (const search of blockedCases) {
      const { fetchCalls, sseCalls } = await runDashboardScript(scriptPath, { search });
      assert.deepEqual(fetchCalls, ["/api/state"], `${label} fetch for ${search}`);
      assert.deepEqual(sseCalls, ["/api/events"], `${label} SSE for ${search}`);
    }
  });

  test(`${label}: allows same-origin relative and absolute api subpaths`, async () => {
    const cases = [
      ["", "/api/state", "/api/events"],
      ["?api=/", "/api/state", "/api/events"],
      ["?api=/subpath", "http://127.0.0.1:8080/subpath/api/state", "http://127.0.0.1:8080/subpath/api/events"],
      ["?api=/subpath/", "http://127.0.0.1:8080/subpath/api/state", "http://127.0.0.1:8080/subpath/api/events"],
      [
        "?api=http://127.0.0.1:8080/subpath/?foo=1#bar",
        "http://127.0.0.1:8080/subpath/api/state",
        "http://127.0.0.1:8080/subpath/api/events",
      ],
      [
        "?api=http://127.0.0.1:8080//evil.com",
        "http://127.0.0.1:8080//evil.com/api/state",
        "http://127.0.0.1:8080//evil.com/api/events",
      ],
    ];

    for (const [search, expectedFetch, expectedSSE] of cases) {
      const { fetchCalls, sseCalls } = await runDashboardScript(scriptPath, { search });
      assert.deepEqual(fetchCalls, [expectedFetch], `${label} fetch for ${search}`);
      assert.deepEqual(sseCalls, [expectedSSE], `${label} SSE for ${search}`);
    }
  });
}

test("ap2-mission-control: escapes HTML and quotes in renderPrivacy and renderDispute and preserves 0/false", async () => {
  const { elements } = await runDashboardScript(ap2SamplePath, {
    statePayload: {
      privacy: {
        redacted_merchant_hidden: '<b data-xss-marker="ap2-privacy">pwn</b>',
        unused_instrument_hidden: false,
        checkout_digest_count: 0,
        payment_digest_count: `<img src='x' onerror="alert(1)">`,
        rows: [
          {
            field: 'claim"1',
            wallet: "w",
            merchant: "m",
            processor: "p",
          },
        ],
      },
      dispute: {
        passed: true,
        mode: "autonomous",
        steps: [
          {
            step: '<b data-xss-marker="ap2-dispute">1</b>',
            status: "ok",
            title: `Check 'quotes' & "double"`,
            detail: "<script>alert(1)</script>",
          },
        ],
      },
    },
  });

  const privacyHTML = elements.get("privacy-root").innerHTML;
  assert.ok(!privacyHTML.includes('<b data-xss-marker="ap2-privacy">'), "privacy-root must not contain raw <b>");
  assert.ok(privacyHTML.includes("&lt;b data-xss-marker=&quot;ap2-privacy&quot;&gt;pwn&lt;/b&gt;"));
  assert.ok(privacyHTML.includes("Unused Card Redacted: false"), "false must render as 'false'");
  assert.ok(privacyHTML.includes("Checkout Digests: 0"), "0 must render as '0'");
  assert.ok(privacyHTML.includes("&lt;img src=&#39;x&#39; onerror=&quot;alert(1)&quot;&gt;"));

  const disputeHTML = elements.get("dispute-root").innerHTML;
  assert.ok(!disputeHTML.includes('<b data-xss-marker="ap2-dispute">'), "dispute-root must not contain raw <b>");
  assert.ok(disputeHTML.includes("Step &lt;b data-xss-marker=&quot;ap2-dispute&quot;&gt;1&lt;/b&gt;:"));
  assert.ok(disputeHTML.includes("Check &#39;quotes&#39; &amp; &quot;double&quot;"));
  assert.ok(disputeHTML.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
});

test("ucp-deal-hunter: escapes quotes in data-id and HTML in renderComparison and preserves 0", async () => {
  const { elements } = await runDashboardScript(ucpSamplePath, {
    statePayload: {
      merchants: [
        {
          id: 'm1" data-xss-attr="ucp-attr',
          name: "Merchant <1>",
          description: "Desc 'test'",
          transport: "mcp",
          discovered: true,
          negotiated_capabilities: ["dev.ucp.shopping.checkout"],
        },
      ],
      comparison: {
        merchant_leg_count: '<b data-xss-marker="ucp-comp">3</b>',
        split_total_text: "$100.00",
        savings_text: "$10.00",
        single_best_name: "Shop",
        single_best_text: "$110.00",
        items: [
          {
            title: "Coffee",
            sku: "SKU-1",
            winner_name: "Merchant",
            winner_transport: "mcp",
            best_text: "$100.00",
            offers: [],
          },
        ],
      },
    },
  });

  const merchantHTML = elements.get("merchant-grid").innerHTML;
  assert.ok(!merchantHTML.includes('data-xss-attr="ucp-attr"'), "merchant-grid must not allow attribute breakout");
  assert.ok(merchantHTML.includes('data-id="m1&quot; data-xss-attr=&quot;ucp-attr"'));

  const matrixHTML = elements.get("matrix-root").innerHTML;
  assert.ok(!matrixHTML.includes('<b data-xss-marker="ucp-comp">'), "matrix-root must not contain raw <b>");
  assert.ok(matrixHTML.includes("Optimal Split (&lt;b data-xss-marker=&quot;ucp-comp&quot;&gt;3&lt;/b&gt; merchants)"));

  // Also verify numeric 0 renders as "0"
  const zeroRes = await runDashboardScript(ucpSamplePath, {
    statePayload: {
      comparison: {
        merchant_leg_count: 0,
        split_total_text: "$0.00",
        savings_text: "$0.00",
        single_best_name: "None",
        single_best_text: "$0.00",
        items: [{ title: "X", sku: "S", winner_name: "W", winner_transport: "mcp", best_text: "$0", offers: [] }],
      },
    },
  });
  assert.ok(zeroRes.elements.get("matrix-root").innerHTML.includes("Optimal Split (0 merchants)"));
});
