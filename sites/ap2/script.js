const command = document.querySelector("#install-command");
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
