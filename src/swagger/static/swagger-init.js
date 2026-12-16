document.addEventListener("DOMContentLoaded", function () {
  const mount = document.getElementById("swagger-ui");
  if (!mount || typeof SwaggerUIBundle !== "function") return;

  const theme = mount.dataset.theme === "light" ? "light" : "dark";
  mount.classList.add("swagger-theme-" + theme);

  const updateAccessibility = function () {
    const serverSelect = mount.querySelector("#servers");
    if (serverSelect) serverSelect.setAttribute("aria-label", mount.dataset.serverLabel);
    mount.querySelectorAll(".opblock-control-arrow, .expand-operation").forEach(function (arrow) {
      arrow.setAttribute("aria-hidden", "true");
      arrow.setAttribute("tabindex", "-1");
    });
    mount.querySelectorAll(".opblock-summary-control a").forEach(function (link) {
      const text = document.createElement("span");
      text.className = link.className;
      text.textContent = link.textContent;
      link.replaceWith(text);
    });
  };
  new MutationObserver(updateAccessibility).observe(mount, { childList: true, subtree: true });
  SwaggerUIBundle({
    url: mount.dataset.specUrl,
    dom_id: "#swagger-ui",
    deepLinking: true,
    presets: [SwaggerUIBundle.presets.apis, SwaggerUIBundle.SwaggerUIStandalonePreset],
    layout: "BaseLayout",
    onComplete: updateAccessibility,
  });
});
