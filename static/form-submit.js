"use strict";

document.addEventListener("submit", (event) => {
  if (event.defaultPrevented || !(event.target instanceof HTMLFormElement)) {
    return;
  }

  const form = event.target;
  const confirmation = form.dataset.confirm;
  if (confirmation && !window.confirm(confirmation)) {
    event.preventDefault();
    return;
  }
  const submitter = event.submitter || form.querySelector(
    'button[type="submit"], button:not([type])',
  );
  if (!(submitter instanceof HTMLButtonElement) || submitter.disabled) {
    return;
  }

  submitter.dataset.originalLabel = submitter.textContent;
  submitter.disabled = true;
  submitter.setAttribute("aria-busy", "true");
  submitter.textContent = submitter.dataset.submittingText || "Working…";
});

window.addEventListener("pageshow", () => {
  document.querySelectorAll("button[aria-busy='true']").forEach((button) => {
    button.disabled = false;
    button.removeAttribute("aria-busy");
    if (button.dataset.originalLabel !== undefined) {
      button.textContent = button.dataset.originalLabel;
      delete button.dataset.originalLabel;
    }
  });
});
