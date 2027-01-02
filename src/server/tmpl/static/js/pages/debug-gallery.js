document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll('[data-component="popover"] [popover]').forEach((popover) => {
    if (typeof popover.showPopover === "function") {
      const state = popover.dataset.state;
      if (["open", "closing", "focus-trapped", "backdrop"].includes(state)) {
        popover.showPopover();
      }
    }
  });

  document.querySelectorAll('[data-component="modal"] dialog').forEach((dialog) => {
    const state = dialog.dataset.state;
    if (state === "focus-trapped" || state === "backdrop") {
      dialog.removeAttribute("open");
      dialog.showModal();
    }
  });

  document.addEventListener("click", (event) => {
    const target = event.target instanceof Element ? event.target : null;
    if (!target) {
      return;
    }
    const popoverButton = target.closest("[data-gallery-popover-toggle]");
    if (popoverButton) {
      const popover = popoverButton.closest('[data-component="popover"]').querySelector("[popover]");
      if (popover.matches(":popover-open")) {
        popover.hidePopover();
      } else {
        popover.showPopover();
      }
      return;
    }

    const modalButton = target.closest("[data-gallery-modal-open], [data-gallery-modal-close]");
    if (!modalButton) {
      return;
    }
    const dialog = modalButton.closest('[data-component="modal"]').querySelector("dialog");
    if (modalButton.matches("[data-gallery-modal-close]")) {
      dialog.close();
      return;
    }
    dialog.close();
    dialog.showModal();
  });
});
