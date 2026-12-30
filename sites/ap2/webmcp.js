(() => {
  "use strict";

  const REGISTRY_KEY = Symbol.for("ap2.abcubed3.dev.webmcp.registered");
  const modelContext =
    (typeof document !== "undefined" && document.modelContext) ||
    (typeof navigator !== "undefined" && navigator.modelContext) ||
    null;

  if (!modelContext || typeof modelContext.registerTool !== "function") {
    return;
  }

  if (document[REGISTRY_KEY]) {
    return;
  }
  document[REGISTRY_KEY] = true;

  const registrationController = new AbortController();
  const registeredNames = [];
  let copyTimeout;

  function text(node) {
    return node ? node.textContent.replace(/\s+/g, " ").trim() : "";
  }

  function cleanLabel(node) {
    return text(node).replace(/[→↗↓]+$/, "").trim();
  }

  function metaContent(name) {
    const el = document.querySelector(`meta[name="${name}"]`);
    return el ? (el.getAttribute("content") || "").trim() : "";
  }

  function extractVersion() {
    const command = text(document.querySelector("#install-command"));
    const match = command.match(/@(v[^\s]+)/);
    return match ? match[1] : null;
  }

  function inferPackageFromUrl(url) {
    if (!url) return null;
    const marker = "/tree/main/";
    const idx = url.indexOf(marker);
    if (idx === -1) return null;
    return url.slice(idx + marker.length).replace(/\/+$/, "") || null;
  }

  function toToolResult(payload) {
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(payload, null, 2),
        },
      ],
    };
  }

  function getScrollBehavior() {
    if (typeof window !== "undefined" && typeof window.matchMedia === "function") {
      return window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth";
    }
    return "smooth";
  }

  function closeMobileNav() {
    const menuToggle = document.querySelector(".menu-toggle");
    const mainNav = document.querySelector("#main-nav");
    if (menuToggle) {
      menuToggle.setAttribute("aria-expanded", "false");
    }
    if (mainNav) {
      mainNav.classList.remove("is-open");
    }
  }

  function announceCopy(message) {
    const copyStatus = document.querySelector("#copy-status");
    if (!copyStatus) return;
    copyStatus.textContent = "";
    setTimeout(() => {
      copyStatus.textContent = message;
    }, 10);
  }

  function readLinks(selector) {
    return [...document.querySelectorAll(selector)].map((link) => ({
      label: cleanLabel(link),
      url: link.getAttribute("href") || "",
    }));
  }

  function activeModuleName() {
    const activeTab = document.querySelector(".install-tab.is-active");
    return activeTab ? activeTab.dataset.module || "ap2" : "ap2";
  }

  function collectPackages() {
    const featured = [...document.querySelectorAll(".capability-card")].map((card) => {
      const topSpans = card.querySelectorAll(".capability-top span");
      return {
        package: text(topSpans[0]),
        title: text(card.querySelector("h3")),
        summary: text(card.querySelector("p")),
        linkLabel: cleanLabel(card.querySelector(".capability-link")),
        url: card.getAttribute("href") || "",
      };
    });

    const additional = [...document.querySelectorAll(".capabilities-foot a")].map((link) => {
      const url = link.getAttribute("href") || "";
      return {
        package: inferPackageFromUrl(url),
        title: cleanLabel(link),
        summary: "",
        linkLabel: cleanLabel(link),
        url,
      };
    });

    return [...featured, ...additional];
  }

  function collectFlow() {
    const steps = [...document.querySelectorAll(".flow-step")].map((stepEl) => {
      const num = parseInt(text(stepEl.querySelector(".flow-number")), 10);
      const link = stepEl.querySelector("a");
      return {
        step: Number.isNaN(num) ? null : num,
        role: text(stepEl.querySelector(".flow-tag")),
        action: text(stepEl.querySelector("h3")),
        summary: text(stepEl.querySelector("p")),
        package: cleanLabel(link),
        url: link ? link.getAttribute("href") || "" : "",
      };
    });

    const noteEl = document.querySelector(".flow-note");
    const noteLink = noteEl ? noteEl.querySelector("a") : null;
    return {
      steps,
      note: noteEl ? text(noteEl.querySelector("p")) : "",
      stateStoresGuideUrl: noteLink ? noteLink.getAttribute("href") || "" : "",
    };
  }

  function buildInstallInfo(moduleName) {
    const version = extractVersion();

    if (moduleName === "otel") {
      return {
        module: "otel",
        modulePath: "ap2.abcubed3.dev/otel",
        version,
        command: version
          ? `go get ap2.abcubed3.dev/otel@${version}`
          : "go get ap2.abcubed3.dev/otel",
        goVersion: "1.27+",
        dependencies: "ap2.abcubed3.dev and go.opentelemetry.io/otel API packages only",
        pkgGoDevUrl: "https://pkg.go.dev/ap2.abcubed3.dev/otel",
        sourceUrl: "https://github.com/abcubed3/ucp-ap2-go/tree/main/otel/ap2",
      };
    }

    return {
      module: "ap2",
      modulePath: "ap2.abcubed3.dev",
      version,
      command: version ? `go get ap2.abcubed3.dev@${version}` : "go get ap2.abcubed3.dev",
      goVersion: "1.27+",
      dependencies: "standard library only",
      pkgGoDevUrl: "https://pkg.go.dev/ap2.abcubed3.dev",
      sourceUrl: "https://github.com/abcubed3/ucp-ap2-go/tree/main/ap2",
    };
  }

  const tools = [
    {
      name: "ap2_get_sdk_overview",
      description:
        "Return an overview of the AP2 for Go SDK (ap2.abcubed3.dev), including version metadata, Go import info, trust boundaries, and key documentation links.",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      annotations: {
        readOnlyHint: true,
      },
      execute: async () => {
        const trustBoundaries = [...document.querySelectorAll(".production-list article")].map(
          (item) => ({
            title: text(item.querySelector("h3")),
            summary: text(item.querySelector("p")),
            tag: text(item.querySelector(".production-code")),
          })
        );

        const facts = [...document.querySelectorAll(".hero-facts span")].map((span) => text(span));

        return toToolResult({
          title: document.title || "",
          description: metaContent("description"),
          specVersion: text(document.querySelector(".eyebrow-version")),
          moduleVersion: extractVersion(),
          activeModule: activeModuleName(),
          goImport: metaContent("go-import"),
          goSource: metaContent("go-source"),
          installCommand: text(document.querySelector("#install-command")),
          facts,
          trustBoundaries,
          links: {
            start: readLinks(".start-links a"),
            production: readLinks(".production-intro a"),
            flowNote: readLinks(".flow-note a"),
            footer: readLinks(".footer-links a"),
          },
        });
      },
    },
    {
      name: "ap2_list_packages",
      description:
        "List AP2 Go SDK packages and additional included modules, optionally filtered by a case-insensitive query string.",
      inputSchema: {
        type: "object",
        properties: {
          query: {
            type: "string",
            description: "Optional case-insensitive filter matched against package path, title, and summary.",
          },
        },
        additionalProperties: false,
      },
      annotations: {
        readOnlyHint: true,
      },
      execute: async (input = {}) => {
        const rawQuery = typeof input.query === "string" ? input.query.trim() : "";
        const q = rawQuery.toLowerCase();
        const allPackages = collectPackages();
        const packages = q
          ? allPackages.filter((pkg) =>
              [pkg.package, pkg.title, pkg.summary, pkg.linkLabel]
                .filter(Boolean)
                .some((field) => field.toLowerCase().includes(q))
            )
          : allPackages;

        return toToolResult({
          count: packages.length,
          query: rawQuery || null,
          packages,
        });
      },
    },
    {
      name: "ap2_get_protocol_flow",
      description:
        "Return the 5-step autonomous AP2 payment flow from wallet delegation to signed receipts, optionally filtered by step number or role.",
      inputSchema: {
        type: "object",
        properties: {
          step: {
            type: "integer",
            minimum: 1,
            maximum: 5,
            description: "Optional step number (1-5) to return.",
          },
          role: {
            type: "string",
            description: "Optional case-insensitive filter matched against role tag, action title, summary, or package link.",
          },
        },
        additionalProperties: false,
      },
      annotations: {
        readOnlyHint: true,
      },
      execute: async (input = {}) => {
        const flow = collectFlow();
        let steps = flow.steps;

        if (Number.isInteger(input.step)) {
          steps = steps.filter((s) => s.step === input.step);
        }

        const rawRole = typeof input.role === "string" ? input.role.trim() : "";
        if (rawRole) {
          const r = rawRole.toLowerCase();
          steps = steps.filter((s) =>
            [s.role, s.action, s.summary, s.package]
              .filter(Boolean)
              .some((field) => field.toLowerCase().includes(r))
          );
        }

        return toToolResult({
          count: steps.length,
          steps,
          note: flow.note,
          stateStoresGuideUrl: flow.stateStoresGuideUrl,
        });
      },
    },
    {
      name: "ap2_get_install_command",
      description:
        "Get the go get installation command and metadata for the AP2 module (ap2.abcubed3.dev) or its OpenTelemetry adapter (ap2.abcubed3.dev/otel).",
      inputSchema: {
        type: "object",
        properties: {
          module: {
            type: "string",
            enum: ["ap2", "otel"],
            description: "Target module to inspect (default: \"ap2\").",
          },
        },
        additionalProperties: false,
      },
      annotations: {
        readOnlyHint: true,
      },
      execute: async (input = {}) => {
        const moduleName = input.module === "otel" ? "otel" : "ap2";
        return toToolResult(buildInstallInfo(moduleName));
      },
    },
    {
      name: "ap2_copy_install_command",
      description:
        "Optionally switch to the ap2 or otel install tab, scroll to the install section, and copy the go get install command to the clipboard when available.",
      inputSchema: {
        type: "object",
        properties: {
          module: {
            type: "string",
            enum: ["ap2", "otel"],
            description: "Optional module tab to activate before copying.",
          },
        },
        additionalProperties: false,
      },
      annotations: {
        readOnlyHint: false,
      },
      execute: async (input = {}) => {
        if (input.module === "ap2" || input.module === "otel") {
          const tab = document.querySelector(`.install-tab[data-module="${input.module}"]`);
          if (tab && typeof tab.click === "function") {
            tab.click();
          }
        }

        const sectionEl = document.querySelector("#get-started");
        if (sectionEl && typeof sectionEl.scrollIntoView === "function") {
          sectionEl.scrollIntoView({ behavior: getScrollBehavior(), block: "start" });
        }

        const mod = activeModuleName();
        const command = text(document.querySelector("#install-command"));
        const copyButton = document.querySelector("[data-copy]");

        if (
          command &&
          typeof navigator !== "undefined" &&
          navigator.clipboard &&
          typeof navigator.clipboard.writeText === "function"
        ) {
          try {
            await navigator.clipboard.writeText(command);
            if (copyButton) {
              const label = copyButton.querySelector(".copy-label");
              if (label) label.textContent = "Copied";
              copyButton.setAttribute("aria-label", "Install command copied");
              clearTimeout(copyTimeout);
              copyTimeout = setTimeout(() => {
                if (label) label.textContent = "Copy";
                copyButton.setAttribute("aria-label", "Copy install command");
              }, 1800);
            }
            announceCopy("Install command copied to clipboard.");
            return toToolResult({
              module: mod,
              command,
              copied: true,
              message: "Install command copied to clipboard.",
            });
          } catch (_error) {
            // Fall through to graceful non-copied response.
          }
        }

        return toToolResult({
          module: mod,
          command,
          copied: false,
          message: "Clipboard unavailable; use the returned command directly.",
        });
      },
    },
    {
      name: "ap2_navigate_section",
      description:
        "Scroll the AP2 page to a named section and update the URL hash.",
      inputSchema: {
        type: "object",
        properties: {
          section: {
            type: "string",
            enum: ["top", "capabilities", "flow", "production", "get-started"],
            description: "Section identifier to scroll into view.",
          },
        },
        required: ["section"],
        additionalProperties: false,
      },
      annotations: {
        readOnlyHint: false,
      },
      execute: async (input = {}) => {
        const allowed = new Set(["top", "capabilities", "flow", "production", "get-started"]);
        const section = typeof input.section === "string" ? input.section : "";
        if (!allowed.has(section)) {
          throw new Error(`Invalid section "${section}". Expected one of: ${[...allowed].join(", ")}.`);
        }

        closeMobileNav();

        const targetEl =
          section === "top" ? document.querySelector("main") || document.body : document.getElementById(section);

        const behavior = getScrollBehavior();
        if (section === "top" && typeof window !== "undefined" && typeof window.scrollTo === "function") {
          window.scrollTo({ top: 0, behavior });
        } else if (targetEl && typeof targetEl.scrollIntoView === "function") {
          targetEl.scrollIntoView({ behavior, block: "start" });
        }

        try {
          if (typeof history !== "undefined" && typeof history.replaceState === "function") {
            const nextUrl = section === "top" ? window.location.pathname + window.location.search : `#${section}`;
            history.replaceState(null, "", nextUrl);
          }
        } catch (_error) {
          // Ignore history errors in restricted contexts.
        }

        const heading = targetEl
          ? text(targetEl.querySelector("h1, h2"))
          : text(document.querySelector("h1"));
        const summary = targetEl ? text(targetEl.querySelector("p")) : "";

        return toToolResult({
          section,
          heading,
          summary,
        });
      },
    },
  ];

  async function registerTool(tool) {
    try {
      await modelContext.registerTool(tool, { signal: registrationController.signal });
      registeredNames.push(tool.name);
    } catch (error) {
      if (error instanceof TypeError) {
        try {
          await modelContext.registerTool(tool);
          registeredNames.push(tool.name);
          return;
        } catch (retryError) {
          console.warn(`[webmcp] Failed to register tool "${tool.name}":`, retryError);
          return;
        }
      }
      console.warn(`[webmcp] Failed to register tool "${tool.name}":`, error);
    }
  }

  for (const tool of tools) {
    void registerTool(tool);
  }

  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("pagehide", () => {
      registrationController.abort();
      if (typeof modelContext.unregisterTool === "function") {
        for (const name of registeredNames) {
          try {
            modelContext.unregisterTool(name);
          } catch (_error) {
            // Ignore teardown errors.
          }
        }
      }
    });
  }
})();
