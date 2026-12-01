"use strict";

(() => {
  const phonePattern = /^(?:09\d{9}|\+639\d{9}|639\d{9})$/;
  const gmailPattern = /^([a-z0-9](?:[a-z0-9.+]*[a-z0-9])?)@gmail\.com$/i;
  const fields = document.querySelectorAll("[data-contact-validation]");

  const normalizeContact = (value) => {
    if (phonePattern.test(value)) {
      if (value.startsWith("09")) return `+63${value.slice(1)}`;
      if (value.startsWith("639")) return `+${value}`;
      return value;
    }
    return value.toLowerCase();
  };

  const validateContact = (value) => {
    if (phonePattern.test(value)) return true;
    const match = value.match(gmailPattern);
    return Boolean(
      match &&
      match[1].length <= 64 &&
      !match[1].includes("..")
    );
  };

  const errorMessage = (value) => {
    if (!value) return "Please enter a valid contact number or Gmail address.";
    return value.includes("@")
      ? "Please enter a valid Gmail address."
      : "Please enter a valid Philippine mobile number.";
  };

  fields.forEach((field) => {
    const form = field.form;
    const error = document.getElementById(
      field.getAttribute("aria-describedby")
    );
    const submitButton = form
      ? form.querySelector('button[type="submit"]')
      : null;

    const validate = () => {
      const value = field.value.trim();
      const isValid = validateContact(value);
      const message = isValid ? "" : errorMessage(value);

      field.setCustomValidity(message);
      field.setAttribute("aria-invalid", String(!isValid));
      if (error) {
        error.textContent = message;
        error.hidden = isValid;
      }
      if (submitButton) submitButton.disabled = !isValid;
      return isValid;
    };

    field.addEventListener("input", validate);
    field.addEventListener("blur", validate);
    validate();

    if (form) {
      form.addEventListener("submit", (event) => {
        if (!validate()) {
          event.preventDefault();
          field.reportValidity();
          return;
        }
        field.value = normalizeContact(field.value.trim());
      });
    }
  });
})();
