// The host owns placement and styling. Render only published text, without session credentials.
(async (script) => {
  if (!script?.dataset.entries) return;
  const source = new URL(script.dataset.entries, script.src);
  if (source.origin !== new URL(script.src).origin) return;
  const response = await fetch(source, { credentials: "omit", referrerPolicy: "no-referrer", redirect: "error" });
  if (!response.ok) return;
  const entries = await response.json();
  if (!Array.isArray(entries) || !entries.length) return;
  const list = document.createElement("ul");
  for (const entry of entries) {
    const item = document.createElement("li");
    const title = document.createElement("strong");
    title.textContent = entry.title;
    item.append(title);
    if (entry.summary) {
      const summary = document.createElement("p");
      summary.textContent = entry.summary;
      item.append(summary);
    }
    list.append(item);
  }
  script.after(list);
})(document.currentScript).catch(() => {});
