(() => {
  "use strict";

  const root = document.getElementById("graphiql");
  if (!root) return;

  try {
    if (!window.GraphiQL || !window.GraphiQL.createFetcher || !window.React || !window.ReactDOM) {
      throw new Error("GraphiQL bundle unavailable");
    }
    const fetcher = window.GraphiQL.createFetcher({ url: root.dataset.endpoint });
    const labelControls = () => {
      root.querySelectorAll("button").forEach((button) => {
        const clone = button.cloneNode(true);
        clone.querySelectorAll("svg").forEach((icon) => icon.remove());
        const visibleName = clone.textContent.trim();
        const iconName = button.querySelector("svg title")?.textContent.trim();
        const name = button.getAttribute("aria-label") || visibleName || iconName;
        if (!name) return;
        if (!button.hasAttribute("aria-label")) button.setAttribute("aria-label", name);
        if (!button.hasAttribute("title")) button.setAttribute("title", name);
      });
    };
    const controlObserver = new MutationObserver(labelControls);
    controlObserver.observe(root, { childList: true, subtree: true });
    const labelEditors = () => {
      const label = root.getAttribute("aria-label") || document.title;
      root.querySelectorAll(".CodeMirror").forEach((editor) => {
        const input = editor.querySelector("textarea");
        const viewport = editor.querySelector(".CodeMirror-scroll");
        if (input && !input.hasAttribute("aria-label")) input.setAttribute("aria-label", label);
        if (viewport) {
          if (viewport.getAttribute("tabindex") !== "0") viewport.setAttribute("tabindex", "0");
          if (!viewport.hasAttribute("aria-label")) viewport.setAttribute("aria-label", label);
        }
      });
    };
    const editorObserver = new MutationObserver(labelEditors);
    editorObserver.observe(root, { attributes: true, attributeFilter: ["tabindex"], childList: true, subtree: true });
    window.ReactDOM.createRoot(root).render(window.React.createElement(window.GraphiQL, { fetcher }));
    labelControls();
    labelEditors();
  } catch {
    root.setAttribute("role", "alert");
    root.textContent = root.dataset.loadError;
  }
})();
