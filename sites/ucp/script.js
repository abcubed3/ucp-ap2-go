const moduleOptions = {
  ucp: {
    command: "go get github.com/abcubed3/ucp-ap2-go/ucp@v0.2.0",
    description: "Full UCP discovery, transports, merchant tools, and the AP2 bridge.",
    detail: "UCP 2026-08-25 · REST, MCP, proxy",
    packageURL: "https://pkg.go.dev/github.com/abcubed3/ucp-ap2-go/ucp",
  },
  ap2: {
    command: "go get github.com/abcubed3/ucp-ap2-go/ap2@v0.2.0",
    description: "Standalone AP2 mandates, verification, and signed receipts. Standard library only.",
    detail: "AP2 v0.2 · zero dependencies",
    packageURL: "https://pkg.go.dev/github.com/abcubed3/ucp-ap2-go/ap2",
  },
  otel: {
    command: "go get github.com/abcubed3/ucp-ap2-go/otel@v0.2.0",
    description: "Optional OpenTelemetry adapters for AP2 and UCP tracing, metrics, and propagation.",
    detail: "Lockstep with UCP · API packages only",
    packageURL: "https://pkg.go.dev/github.com/abcubed3/ucp-ap2-go/otel",
  },
};

const tabs = [...document.querySelectorAll(".install-tab")];
const command = document.querySelector("#install-command");
const description = document.querySelector("#module-description");
const detail = document.querySelector("#module-detail");
const docsLink = document.querySelector(".install-links a");
const copyButton = document.querySelector("[data-copy]");
let copyTimeout;

for (const tab of tabs) {
  tab.addEventListener("click", () => {
    const option = moduleOptions[tab.dataset.module];
    if (!option) return;
    for (const candidate of tabs) {
      const active = candidate === tab;
      candidate.classList.toggle("is-active", active);
      candidate.setAttribute("aria-selected", String(active));
      candidate.tabIndex = active ? 0 : -1;
    }
    command.textContent = option.command;
    description.textContent = option.description;
    detail.textContent = option.detail;
    docsLink.href = option.packageURL;
    document.querySelector("#module-panel").setAttribute("aria-labelledby", tab.id);
    copyButton.querySelector(".copy-label").textContent = "Copy";
    copyButton.setAttribute("aria-label", "Copy install command");
  });

  tab.addEventListener("keydown", (event) => {
    const currentIndex = tabs.indexOf(tab);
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
    tabs[nextIndex].click();
  });
}

copyButton.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(command.textContent);
    copyButton.querySelector(".copy-label").textContent = "Copied";
    copyButton.setAttribute("aria-label", "Install command copied");
    clearTimeout(copyTimeout);
    copyTimeout = setTimeout(() => {
      copyButton.querySelector(".copy-label").textContent = "Copy";
      copyButton.setAttribute("aria-label", "Copy install command");
    }, 1800);
  } catch (error) {
    copyButton.querySelector(".copy-label").textContent = "Select";
    copyButton.setAttribute("aria-label", "Clipboard unavailable; select the command to copy");
  }
});

const menuToggle = document.querySelector(".menu-toggle");
const mainNav = document.querySelector("#main-nav");
menuToggle.addEventListener("click", () => {
  const expanded = menuToggle.getAttribute("aria-expanded") === "true";
  menuToggle.setAttribute("aria-expanded", String(!expanded));
  mainNav.classList.toggle("is-open", !expanded);
});

mainNav.addEventListener("click", (event) => {
  if (!event.target.closest("a")) return;
  menuToggle.setAttribute("aria-expanded", "false");
  mainNav.classList.remove("is-open");
});

window.addEventListener("resize", () => {
  if (window.innerWidth > 650) {
    menuToggle.setAttribute("aria-expanded", "false");
    mainNav.classList.remove("is-open");
  }
});
