"use strict";

const cards = document.querySelector("#endpoint-cards");
if (cards) {
  const template = document.querySelector("#endpoint-template");
  const add = document.querySelector("#add-endpoint");
  const form = document.querySelector("#endpoint-form");
  const previousNames = new WeakMap();
  const initialCards = new Map(Array.from(cards.children, (card) => [card, cardValues(card)]));
  let hasUnsavedChanges = false;
  let nextID = Math.max(0, ...Array.from(cards.querySelectorAll('[name="endpoint"]'), (input) => Number(input.value))) + 1;

  function cardValues(card) {
    return JSON.stringify(Array.from(card.querySelectorAll("[name]"), (field) => field.value));
  }

  function confirmUnload(event) {
    event.preventDefault();
    event.returnValue = true;
  }

  function refreshUnsavedChanges() {
    hasUnsavedChanges = form.hasAttribute("data-draft") || cards.children.length !== initialCards.size;
    for (const card of cards.children) {
      const modified = card.hasAttribute("data-draft") || initialCards.get(card) !== cardValues(card);
      card.classList.toggle("is-modified", modified);
      hasUnsavedChanges ||= modified;
    }
    if (hasUnsavedChanges) {
      window.addEventListener("beforeunload", confirmUnload);
    } else {
      window.removeEventListener("beforeunload", confirmUnload);
    }
  }

  form.addEventListener("submit", () => window.removeEventListener("beforeunload", confirmUnload));
  form.addEventListener("invalid", (event) => {
    const editor = event.target.closest(".endpoint-editor");
    if (editor) {
      editor.open = true;
    }
  }, true);
  window.addEventListener("pageshow", refreshUnsavedChanges);

  function confirmNavigation(event) {
    if (hasUnsavedChanges && !window.confirm("Leave Endpoints without saving your changes?")) {
      event.preventDefault();
      return;
    }
    window.removeEventListener("beforeunload", confirmUnload);
  }

  const header = document.querySelector(".top");
  header.addEventListener("click", (event) => {
    const link = event.target.closest("a[href]");
    if (!link || link.target || event.defaultPrevented || event.button !== 0 ||
        event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) {
      return;
    }
    confirmNavigation(event);
  });
  header.querySelector('form[action="/logout"]').addEventListener("submit", confirmNavigation);

  function refreshCards() {
    const endpoints = cards.querySelectorAll("[data-endpoint]");
    endpoints.forEach((card, index) => {
      const input = card.querySelector("[data-endpoint-name]");
      input.placeholder = "Endpoint " + (index + 1);
      card.querySelector("[data-remove-endpoint]").disabled = endpoints.length <= 2;
    });
  }

  add.addEventListener("click", () => {
    const id = String(nextID++);
    const fragment = template.content.cloneNode(true);
    for (const element of fragment.querySelectorAll("[id], [name], [for], [value]")) {
      for (const attribute of ["id", "name", "for", "value"]) {
        const value = element.getAttribute(attribute);
        if (value?.includes("__id__")) {
          element.setAttribute(attribute, value.replace("__id__", id));
        }
      }
    }
    const card = fragment.querySelector("[data-endpoint]");
    // The server template cannot include certificates uploaded in this session.
    const selected = cards.querySelector("[data-ca-certificate]");
    for (const option of selected.options) {
      if (option.value.startsWith("certificates/") &&
          !Array.from(card.querySelector("select").options).some((entry) => entry.value === option.value)) {
        card.querySelector("select").add(new Option(option.text, option.value));
      }
    }
    card.querySelector("[data-endpoint-name]").readOnly = true;
    cards.append(fragment);
    refreshCards();
    refreshUnsavedChanges();
    card.querySelector('input[type="url"]').focus();
  });

  cards.addEventListener("click", (event) => {
    const test = event.target.closest("[data-test-endpoint]");
    if (test) {
      testConnection(test);
      return;
    }
    const remove = event.target.closest("[data-remove-endpoint]");
    if (remove && !remove.disabled) {
      remove.closest("[data-endpoint]").remove();
      refreshCards();
      refreshUnsavedChanges();
      add.focus();
    }
  });

  function connectionFields(card) {
    const fields = new URLSearchParams({
      csrf: form.elements.csrf.value,
      revision: form.elements.revision.value,
    });
    for (const input of card.querySelectorAll("[name]")) {
      fields.set(input.name, input.value);
    }
    return fields;
  }

  async function testConnection(button) {
    const card = button.closest("[data-endpoint]");
    const status = card.querySelector("[data-connection-status]");
    const fields = connectionFields(card);
    status.textContent = "Testing connection…";
    status.classList.remove("error");
    status.hidden = false;
    button.disabled = true;
    try {
      const response = await fetch("/endpoints/test", { method: "POST", body: fields });
      if (response.status === 401) {
        window.location.assign("/login");
        return;
      }
      const result = await response.json();
      if (connectionFields(card).toString() !== fields.toString()) {
        status.textContent = "Endpoint fields changed. Run the test again.";
      } else {
        status.textContent = response.ok ? "Connection successful · " + localTimeFormat.format(new Date()) :
          result.error || "Connection failed.";
        status.classList.toggle("error", !response.ok);
      }
    } catch {
      status.textContent = "Could not test the connection. Reload Endpoints and try again.";
      status.classList.add("error");
    } finally {
      button.disabled = false;
    }
  }

  cards.addEventListener("input", (event) => {
    if (event.target.matches("[name^='endpoint.']")) {
      const card = event.target.closest("[data-endpoint]");
      if (event.target.type === "url") {
        card.querySelector("[data-endpoint-url]").textContent = event.target.value || "Server URL needed";
      } else if (event.target.matches("[data-ca-certificate]")) {
        card.querySelector("[data-endpoint-certificate]").textContent =
          event.target.value ? event.target.selectedOptions[0].text : "System certificates";
      }
      refreshUnsavedChanges();
      if (!event.target.matches("[data-endpoint-name]") && !card.querySelector("[data-test-endpoint]").disabled) {
        card.querySelector("[data-connection-status]").hidden = true;
      }
    }
  });

  function beginRename(input) {
    if (input.readOnly) {
      previousNames.set(input, input.value);
      input.readOnly = false;
      input.focus();
      input.select();
    }
  }

  function finishRename(input, cancel = false) {
    if (previousNames.has(input)) {
      input.value = cancel ? previousNames.get(input) : input.value.trim();
      input.readOnly = true;
      previousNames.delete(input);
      input.setSelectionRange(0, 0);
      refreshUnsavedChanges();
    }
  }

  cards.addEventListener("dblclick", (event) => {
    if (event.target.matches("[data-endpoint-name]")) {
      beginRename(event.target);
    }
  });

  cards.addEventListener("focusout", (event) => {
    if (event.target.matches("[data-endpoint-name]")) {
      finishRename(event.target);
    }
  });

  cards.addEventListener("keydown", (event) => {
    const input = event.target;
    if (!input.matches("[data-endpoint-name]") || event.isComposing) {
      return;
    }
    if (input.readOnly && (event.key === "Enter" || event.key === "F2")) {
      event.preventDefault();
      beginRename(input);
    } else if (!input.readOnly && (event.key === "Enter" || event.key === "Escape")) {
      event.preventDefault();
      finishRename(input, event.key === "Escape");
    }
  });

  for (const input of cards.querySelectorAll("[data-endpoint-name]")) {
    input.readOnly = true;
  }
  refreshCards();
  refreshUnsavedChanges();
}
