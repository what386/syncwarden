"use strict";

const certificateCards = document.querySelector("#endpoint-cards");

if (certificateCards) {
  certificateCards.addEventListener("click", (event) => {
    const button = event.target.closest("[data-upload-certificate]");
    if (button) {
      button.closest("[data-endpoint]").querySelector("[data-certificate-file]").click();
    }
  });

  certificateCards.addEventListener("change", async (event) => {
    const input = event.target;
    if (!input.matches("[data-certificate-file]") || input.files.length === 0) {
      return;
    }
    const card = input.closest("[data-endpoint]");
    const button = card.querySelector("[data-upload-certificate]");
    const status = card.querySelector("[data-certificate-status]");
    const picker = card.querySelector("[data-ca-certificate]");
    const previousChoice = picker.value;
    const body = new FormData();
    body.set("csrf", input.form.elements.csrf.value);
    body.set("certificate", input.files[0]);
    input.value = "";
    button.disabled = true;
    let failed = false;
    status.textContent = "Uploading certificate…";
    status.classList.remove("error");
    status.hidden = false;

    try {
      const response = await fetch("/settings/certificates", {
        method: "POST",
        headers: { Accept: "application/json" },
        body,
      });
      if (response.status === 401) {
        window.location.assign("/login");
        return;
      }
      const result = await response.json();
      if (!response.ok) {
        failed = true;
        status.textContent = result.error || "Could not upload the certificate.";
        return;
      }

      for (const field of certificateCards.querySelectorAll("[data-ca-certificate]")) {
        if (!Array.from(field.options).some((option) => option.value === result.value)) {
          field.add(new Option(result.name, result.value));
        }
      }
      if (picker.value === previousChoice) {
        picker.value = result.value;
        picker.dispatchEvent(new Event("input", { bubbles: true }));
        status.textContent = "Certificate uploaded and selected. Save endpoints to apply it.";
      } else {
        status.textContent = "Certificate uploaded.";
      }
    } catch {
      failed = true;
      status.textContent = "Could not upload the certificate. Reload Endpoints and try again.";
    } finally {
      status.classList.toggle("error", failed);
      button.disabled = false;
    }
  });
}
