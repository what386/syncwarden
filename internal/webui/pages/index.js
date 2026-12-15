"use strict";

const dashboard = document.querySelector("#dashboard");
const connection = document.querySelector("#connection-status");
let lastMarkup;
const previewDialog = document.querySelector("#preview-dialog");
const previewResult = document.querySelector("#preview-result");

const topologyObserver = new ResizeObserver(([{ target: list }]) => {
  const first = list.firstElementChild;
  if (!first) return;

  let last = first;
  for (const node of list.children) {
    const onFirstRow = node.offsetTop === first.offsetTop;
    node.classList.toggle("is-branch", onFirstRow);
    if (onFirstRow) last = node;
  }

  const bounds = list.getBoundingClientRect();
  const left = first.getBoundingClientRect();
  const right = last.getBoundingClientRect();
  list.style.setProperty("--rail-start", `${left.left + left.width / 2 - bounds.left}px`);
  list.style.setProperty("--rail-end", `${bounds.right - right.left - right.width / 2}px`);
});

function observeTopology() {
  topologyObserver.disconnect();
  const list = dashboard.querySelector(".vault-nodes");
  if (list) topologyObserver.observe(list);
}

observeTopology();

function updateCountdowns() {
  const now = Date.now();
  for (const timer of dashboard.querySelectorAll("[data-countdown]")) {
    const target = new Date(timer.dateTime);
    const seconds = Math.max(0, Math.ceil((target - now) / 1000));
    const minutes = Math.ceil(seconds / 60);
    timer.textContent = seconds === 0 ? "Due" :
      minutes < 60 ? `${minutes} min` : localTimeFormat.format(target);
  }
}

updateCountdowns();
window.setInterval(updateCountdowns, 1000);

let dialogRequest;

previewDialog.addEventListener("close", () => {
  dialogRequest?.abort();
  dialogRequest = undefined;
  previewResult.replaceChildren();
});

async function runDialogAction(event) {
  const action = event.submitter?.value;
  if (!["preview", "inspect-conflicts", "resolve-conflict"].includes(action)) {
    return;
  }
  event.preventDefault();
  if (dialogRequest) {
    return;
  }
  const fields = new URLSearchParams(new FormData(event.target, event.submitter));
  const endpoint = event.target.getAttribute("action");
  const request = new AbortController();
  dialogRequest = request;
  const preview = action === "preview";
  previewDialog.querySelector("#preview-title").textContent = preview ? "Sync preview" : "Resolve conflicts";
  previewResult.className = "panel-note";
  previewResult.textContent = preview ? "Preparing preview…" :
    action === "resolve-conflict" ? "Applying selected version…" : "Checking current versions…";
  if (!previewDialog.open) {
    previewDialog.showModal();
  }

  try {
    const response = await fetch(endpoint, { method: "POST", body: fields, signal: request.signal });
    if (response.status === 401) {
      window.location.assign("/login");
      return;
    }
    const result = await response.text();
    if (request.signal.aborted || !previewDialog.open) {
      return;
    }
    if (!response.ok) {
      throw new Error(response.status === 409 ? result.trim() : "Could not complete the request. Try again.");
    }
    previewResult.className = "";
    previewResult.innerHTML = result;
    localizeTimes(previewResult);
    const current = previewResult.querySelector("[data-current-conflicts]");
    const badge = dashboard.querySelector("[data-dashboard-conflict-count]");
    if (current && badge) {
      badge.textContent = current.dataset.currentConflicts;
      badge.classList.toggle("error", current.dataset.currentConflicts !== "0");
      badge.closest("button").hidden = current.dataset.currentConflicts === "0";
    }
  } catch (error) {
    if (!request.signal.aborted && previewDialog.open) {
      previewResult.className = "panel-note error-text";
      previewResult.textContent = error.message;
    }
  } finally {
    if (dialogRequest === request) {
      dialogRequest = undefined;
    }
  }
}

dashboard.addEventListener("submit", runDialogAction);
previewDialog.addEventListener("submit", runDialogAction);

document.addEventListener("click", (event) => {
  const menu = dashboard.querySelector(".actions-menu[open]");
  if (menu && !menu.contains(event.target)) {
    menu.open = false;
  }
});

dashboard.addEventListener("keydown", (event) => {
  const menu = event.target.closest(".actions-menu[open]");
  if (menu && event.key === "Escape") {
    menu.open = false;
    menu.querySelector("summary").focus();
  }
});

async function refreshDashboard() {
  if (document.hidden || previewDialog.open ||
      dashboard.contains(document.activeElement) || window.getSelection()?.toString()) {
    return;
  }
  try {
    const response = await fetch("/dashboard", { signal: AbortSignal.timeout(8000) });
    if (response.status === 401) {
      window.location.assign("/login");
      return;
    }
    if (!response.ok) {
      connection.hidden = false;
      return;
    }
    const markup = await response.text();
    connection.hidden = true;
    if (!previewDialog.open &&
        !dashboard.contains(document.activeElement) && lastMarkup !== markup) {
      const open = new Set(Array.from(dashboard.querySelectorAll("[data-dashboard-disclosure][open]"), (el) => el.dataset.dashboardDisclosure));
      dashboard.innerHTML = markup;
      observeTopology();
      for (const disclosure of dashboard.querySelectorAll("[data-dashboard-disclosure]")) {
        disclosure.open = open.has(disclosure.dataset.dashboardDisclosure);
      }
      localizeTimes(dashboard);
      updateCountdowns();
      lastMarkup = markup;
    }
  } catch {
    connection.hidden = false;
  }
}

async function poll() {
  await refreshDashboard();
  schedulePoll();
}

function schedulePoll() {
  window.setTimeout(poll, dashboard.querySelector(".topology-hub.is-syncing") ? 1000 : 4000);
}

schedulePoll();
