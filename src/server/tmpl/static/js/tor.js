(() => {
  const progress = document.querySelector("[data-tor-vanity-progress]");
  if (!progress) return;

  let previousState = progress.dataset.state || "idle";
  const poll = async () => {
    if (document.hidden) return;
    try {
      const response = await fetch(window.location.href, {
        credentials: "same-origin",
        headers: { Accept: "text/html" },
        cache: "no-store",
      });
      if (!response.ok) return;
      const page = new DOMParser().parseFromString(await response.text(), "text/html");
      const next = page.querySelector("[data-tor-vanity-progress]");
      if (!next) return;
      progress.textContent = next.textContent;
      progress.dataset.state = next.dataset.state || "idle";
      const nextState = progress.dataset.state;
      if (nextState === "found" && previousState !== "found") window.location.reload();
      previousState = nextState;

      const bandwidth = document.querySelector("[data-tor-bandwidth-progress]");
      const nextBandwidth = page.querySelector("[data-tor-bandwidth-progress]");
      if (bandwidth && nextBandwidth) {
        const currentBar = bandwidth.querySelector("progress");
        const nextBar = nextBandwidth.querySelector("progress");
        const currentText = bandwidth.querySelector("span");
        const nextText = nextBandwidth.querySelector("span");
        if (currentBar && nextBar) currentBar.value = nextBar.value;
        if (currentText && nextText) currentText.textContent = nextText.textContent;
      }
      const warning = document.querySelector("[data-tor-bandwidth-warning]");
      const nextWarning = page.querySelector("[data-tor-bandwidth-warning]");
      if (warning && nextWarning) {
        warning.textContent = nextWarning.textContent;
        warning.hidden = nextWarning.hidden;
      }
    } catch {
      // Keep the last server-rendered status when a poll cannot reach the server.
    }
  };

  window.setInterval(poll, 2000);
})();
