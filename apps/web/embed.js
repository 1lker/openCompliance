// The build supplies only the visitor strings. No framework or third-party requests.
(async function mount(labels) {
  const script = document.currentScript;
  const site = script.dataset.site;
  const endpoint = new URL("/api/cookie-banner/" + encodeURIComponent(site), script.src);
  const key = "cookie-choice:" + site;
  const response = await fetch(endpoint, { credentials: "omit", cache: "no-store" });
  if (!response.ok) return;
  const { version, settings } = await response.json();
  if (settings.origin !== location.origin) return;

  const text = navigator.languages.map(locale =>
    settings.texts.find(t => t.language === locale.split("-")[0])
  ).find(Boolean) || settings.texts[0];
  const words = labels[text.language];
  const send = data => fetch(endpoint, {
    method: "POST", credentials: "omit", keepalive: true, body: JSON.stringify({ version, ...data }),
  });
  let previousNames;
  function scan() {
    try {
      const names = [...new Set(document.cookie.split(";").map(pair => pair.split("=")[0].trim())
        .filter(name => /^[a-zA-Z0-9._-]{1,128}$/.test(name)))].sort().slice(0, 100);
      if (!names.length || previousNames === names.join(",")) return;
      previousNames = names.join(",");
      send({ kind: "scan", names }).catch(() => { previousNames = undefined; });
    } catch { /* Cookie access can be disabled. */ }
  }
  function announce(accepted) {
    window.dispatchEvent(new CustomEvent("cookie-consent", {
      detail: { version, accepted: ["essential", ...accepted] },
    }));
    setTimeout(scan, 1500);
  }

  // A choice the server could not take now is kept and sent again, on this page and on later ones:
  // a consent record must not get lost to a limit or a bad connection.
  let retryDelay = 60000;
  let chosen;
  const newest = () => {
    try { return JSON.parse(localStorage.getItem(key)) ?? chosen; } catch { return chosen; }
  };
  async function report(choice) {
    chosen = choice;
    let status = 0;
    try {
      const { visitor, language, accepted } = choice;
      status = (await send({ kind: "choice", visitor, language, accepted })).status;
    } catch { /* Offline or blocked: sent again below. */ }
    const current = newest();
    // A newer choice, here or in another tab, sends itself.
    if (current.at !== choice.at || current.version !== version) return;
    if (status && status !== 429 && status < 500) {
      try { localStorage.setItem(key, JSON.stringify({ ...current, unsent: undefined })); } catch { /* Session only. */ }
      return;
    }
    setTimeout(() => {
      const latest = newest();
      if (latest.unsent && latest.at === choice.at) void report(choice);
    }, retryDelay);
    retryDelay = Math.min(retryDelay * 2, 3600000);
  }

  let saved;
  try { saved = JSON.parse(localStorage.getItem(key)); } catch { /* Storage is optional. */ }
  const visitor = /^[a-f0-9]{32}$/.test(saved?.visitor) ? saved.visitor :
    Array.from(crypto.getRandomValues(new Uint8Array(16)), n => n.toString(16).padStart(2, "0")).join("");
  let accepted = saved?.version === version && Array.isArray(saved.accepted)
    ? settings.categories.filter(name => saved.accepted.includes(name)) : null;

  const host = document.createElement("div");
  const root = host.attachShadow({ mode: "closed" });
  const add = (parent, tag, content) => {
    const el = document.createElement(tag);
    if (content) el.textContent = content;
    parent.append(el);
    return el;
  };
  const style = add(root, "style");
  if (script.nonce) style.nonce = script.nonce;
  style.textContent = `
    :host { all:initial; position:fixed; inset:auto 16px 16px auto; z-index:2147483646;
      font:15px/1.5 system-ui,sans-serif; color-scheme:light dark; color:CanvasText }
    section,button { background:Canvas; color:CanvasText; border:1px solid color-mix(in srgb,CanvasText 20%,transparent) }
    section { box-sizing:border-box; width:min(420px,100vw - 32px); max-height:calc(100dvh - 32px);
      overflow:auto; padding:22px; border-radius:18px; box-shadow:0 8px 36px #0002; overflow-wrap:anywhere }
    h2 { margin:0; font-size:19px; line-height:1.3 }
    p { margin:8px 0 16px; white-space:pre-line }
    label { display:flex; align-items:center; gap:10px; padding:9px 0; cursor:pointer }
    input { margin:0; width:18px; height:18px; accent-color:CanvasText }
    footer { display:flex; flex-wrap:wrap; gap:8px; margin-top:14px }
    button { cursor:pointer; padding:10px 14px; border-radius:10px; font:600 14px/1.4 system-ui }
    footer button { flex:1 1 135px }
    footer button:last-child { flex-basis:100%; background:CanvasText; color:Canvas }
    button:hover { opacity:.82 }
    button:disabled { cursor:wait; opacity:.6 }
  `;
  host.lang = text.language;
  const panel = add(root, "section");
  panel.setAttribute("aria-labelledby", "title");
  add(panel, "h2", text.title).id = "title";
  add(panel, "p", text.message);
  const inputs = new Map();
  for (const name of ["essential", ...settings.categories]) {
    const label = add(panel, "label");
    const input = add(label, "input");
    input.type = "checkbox";
    input.disabled = name === "essential";
    input.checked = input.disabled || !!accepted?.includes(name);
    label.append(words[name]);
    inputs.set(name, input);
  }
  const footer = add(panel, "footer");
  const reopen = add(root, "button", words.manage);
  function display(open) {
    panel.hidden = !open;
    reopen.hidden = open;
  }
  reopen.onclick = () => {
    display(true);
    inputs.get(settings.categories[0]).focus();
  };
  for (const action of ["reject", "accept", "save"]) {
    add(footer, "button", words[action]).onclick = () => {
      const selected = settings.categories.filter(name =>
        action === "accept" || (action === "save" && inputs.get(name).checked));
      // A slow or refused report must never prevent a visitor from changing their choice.
      const choice = { visitor, version, language: text.language, accepted: selected, at: Date.now(), unsent: true };
      try { localStorage.setItem(key, JSON.stringify(choice)); } catch { /* Session only. */ }
      for (const name of settings.categories) inputs.get(name).checked = selected.includes(name);
      display(false);
      reopen.focus();
      announce(selected);
      void report(choice);
    };
  }
  display(!accepted);
  document.body.append(host);
  scan();
  window.addEventListener("cookie-scan", scan);
  if (accepted) announce(accepted);
  if (accepted && saved.unsent) void report({ ...saved, visitor, accepted });
})(VISITOR_LABELS).catch(() => { /* Leave optional services off if the notice is unavailable. */ });
