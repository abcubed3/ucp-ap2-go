const moduleOptions = {
  ucp: {
    command: "go get ucp.abcubed3.dev@v0.6.0",
    description: "UCP discovery, typed schemas, merchant services, and protocol transports.",
    detail: "UCP 2026-08-25 · REST, MCP, A2A",
    packageURL: "https://pkg.go.dev/ucp.abcubed3.dev",
    sourceURL: "https://github.com/abcubed3/ucp-ap2-go/tree/main/ucp",
    sourceLabel: "UCP source",
  },
  otel: {
    command: "go get ucp.abcubed3.dev/otel@v0.6.0",
    description: "Optional OpenTelemetry adapters for UCP hooks, trace context, and protocol events.",
    detail: "Lockstep with UCP · API packages only",
    packageURL: "https://pkg.go.dev/ucp.abcubed3.dev/otel",
    sourceURL: "https://github.com/abcubed3/ucp-ap2-go/tree/main/otel/ucp",
    sourceLabel: "OpenTelemetry source",
  },
  connect: {
    command: "go get ucp.abcubed3.dev/connect@v0.6.0",
    description: "ConnectRPC, gRPC, and gRPC-Web bindings for UCP, A2A v1.0, and split microservice backends.",
    detail: "Lockstep with UCP · HTTP/2 & h2c",
    packageURL: "https://pkg.go.dev/ucp.abcubed3.dev/connect",
    sourceURL: "https://github.com/abcubed3/ucp-ap2-go/tree/main/connect",
    sourceLabel: "Connect source",
  },
};

const tabs = [...document.querySelectorAll(".install-tab")];
const command = document.querySelector("#install-command");
const description = document.querySelector("#module-description");
const detail = document.querySelector("#module-detail");
const installLinks = document.querySelectorAll(".install-links a");
const docsLink = installLinks[0];
const sourceLink = installLinks[1];
const copyButton = document.querySelector("[data-copy]");
const copyStatus = document.querySelector("#copy-status");
let copyTimeout;

function announceCopy(message) {
  if (!copyStatus) return;
  copyStatus.textContent = "";
  setTimeout(() => {
    copyStatus.textContent = message;
  }, 10);
}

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
    if (docsLink) docsLink.href = option.packageURL;
    if (sourceLink) {
      sourceLink.href = option.sourceURL;
      sourceLink.innerHTML = `${option.sourceLabel} <span aria-hidden="true">↗</span>`;
    }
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
    announceCopy("Install command copied to clipboard.");
    clearTimeout(copyTimeout);
    copyTimeout = setTimeout(() => {
      copyButton.querySelector(".copy-label").textContent = "Copy";
      copyButton.setAttribute("aria-label", "Copy install command");
    }, 1800);
  } catch (error) {
    copyButton.querySelector(".copy-label").textContent = "Select";
    copyButton.setAttribute("aria-label", "Clipboard unavailable; select the command to copy");
    announceCopy("Clipboard unavailable. Select the install command to copy.");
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

document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && mainNav.classList.contains("is-open")) {
    menuToggle.setAttribute("aria-expanded", "false");
    mainNav.classList.remove("is-open");
    menuToggle.focus();
  }
});

const launchDemoBtn = document.querySelector("[data-launch-demo]");
const demoFrameWrap = document.querySelector("#demo-frame-wrap");
if (launchDemoBtn && demoFrameWrap) {
  launchDemoBtn.addEventListener("click", () => {
    if (!demoFrameWrap.querySelector("iframe")) {
      const iframe = document.createElement("iframe");
      iframe.src = launchDemoBtn.dataset.launchDemo;
      iframe.title = "UCP Deal Hunter Interactive Demo";
      iframe.loading = "eager";
      demoFrameWrap.appendChild(iframe);
    }
    demoFrameWrap.hidden = false;
    launchDemoBtn.closest(".demo-preview").hidden = true;
  });

  window.addEventListener("message", (event) => {
    if (event.origin !== window.location.origin) return;
    if (event.data && event.data.type === "ucp-ap2-demo-resize" && event.data.sample === "ucp-deal-hunter") {
      const iframe = demoFrameWrap.querySelector("iframe");
      if (iframe && typeof event.data.height === "number" && event.data.height > 400) {
        iframe.style.height = `${Math.ceil(event.data.height)}px`;
      }
    }
  });
}
