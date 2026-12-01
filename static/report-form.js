"use strict";

(() => {
  const alphanumericTextPattern = /^[\p{L}\p{N}\s]+$/u;
  document.querySelectorAll("[data-alphanumeric-text]").forEach((field) => {
    const validate = () => {
      const value = field.value;
      const isValid = !value || (
        value.trim().length > 0 && alphanumericTextPattern.test(value)
      );
      field.setCustomValidity(
        isValid ? "" : "Use letters, numbers, and spaces only."
      );
    };

    field.addEventListener("input", validate);
    validate();
  });

  const manualItemIdInput = document.querySelector("[data-alphanumeric-id]");
  if (manualItemIdInput) {
    const itemIdPattern = /^[\p{L}\p{N}]+$/u;
    const validateItemId = () => {
      const value = manualItemIdInput.value.trim();
      const isValid = !value || (
        itemIdPattern.test(value) && !["N/A", "NA"].includes(value.toUpperCase())
      );
      manualItemIdInput.setCustomValidity(
        isValid
          ? ""
          : "Use letters and numbers only, with no spaces; N/A is not allowed."
      );
    };

    manualItemIdInput.addEventListener("input", validateItemId);
    validateItemId();
  }

  const statusSelect = document.getElementById("status");
  const dateLabel = document.getElementById("date_reported_label");
  if (statusSelect && dateLabel) {
    const updateDateLabel = () => {
      dateLabel.textContent = statusSelect.value === "Found"
        ? "Date found"
        : statusSelect.value === "Lost"
          ? "Date lost"
          : "Date lost or found";
    };

    statusSelect.addEventListener("change", updateDateLabel);
    updateDateLabel();
  }

  const categorySelect = document.getElementById("category");
  const customCategoryField = document.getElementById("custom-category-field");
  const customCategoryInput = document.getElementById("category_other");
  if (categorySelect && customCategoryField && customCategoryInput) {
    const updateCustomCategory = () => {
      const needsCustomCategory = categorySelect.value === "Other";
      customCategoryField.hidden = !needsCustomCategory;
      customCategoryInput.required = needsCustomCategory;
    };

    categorySelect.addEventListener("change", updateCustomCategory);
    updateCustomCategory();
  }

  const idModeSelect = document.getElementById("item_id_mode");
  const manualIdField = document.getElementById("manual-item-id-field");
  const itemIdInput = document.getElementById("item_id");
  const automaticIdHint = document.getElementById("automatic-item-id-hint");
  if (idModeSelect && manualIdField && itemIdInput && automaticIdHint) {
    const updateIdMode = () => {
      const automatic = idModeSelect.value === "automatic";
      manualIdField.hidden = automatic;
      manualIdField.style.display = automatic ? "none" : "";
      itemIdInput.disabled = automatic;
      itemIdInput.required = !automatic;
      automaticIdHint.hidden = !automatic;
      automaticIdHint.style.display = automatic ? "" : "none";
    };

    idModeSelect.addEventListener("change", updateIdMode);
    updateIdMode();
  }
})();
