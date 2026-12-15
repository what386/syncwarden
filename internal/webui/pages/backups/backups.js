"use strict";

const backups = document.querySelector("#backups");

async function refreshBackups() {
  try {
    const response = await fetch(location.pathname + location.search, { signal: AbortSignal.timeout(6000) });
    if (response.ok) {
      const page = new DOMParser().parseFromString(await response.text(), "text/html");
      if (!page.querySelector("#backups")) {
        location.assign("/login");
        return;
      }
      if (!page.querySelector("#backups[data-busy]")) {
        location.reload();
        return;
      }
    }
  } catch {
    // Retry on the next poll.
  }
  window.setTimeout(refreshBackups, 2000);
}

if (backups.hasAttribute("data-busy")) {
  window.setTimeout(refreshBackups, 2000);
}
