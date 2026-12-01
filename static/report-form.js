"use strict";

(() => {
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
