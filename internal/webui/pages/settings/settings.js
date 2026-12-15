"use strict";

const settingsForm = document.querySelector("#settings-form");
if (settingsForm) {
  const initial = new URLSearchParams(new FormData(settingsForm)).toString();
  const unsaved = settingsForm.querySelector("[data-unsaved-settings]");
  const refresh = () => {
    const dirty = new URLSearchParams(new FormData(settingsForm)).toString() !== initial;
    settingsForm.classList.toggle("is-modified", dirty);
    unsaved.hidden = !dirty;
  };
  settingsForm.addEventListener("input", refresh);
  window.addEventListener("pageshow", refresh);
  settingsForm.addEventListener("invalid", (event) => {
    const section = event.target.closest("details");
    if (section) {
      section.open = true;
    }
  }, true);
}
