document.documentElement.classList.add("enhanced");
const searchIndex = new URL("search.json", document.currentScript.src);
const dialog = document.querySelector("dialog");
const messages = JSON.parse(dialog.dataset.messages);
const t = (key) => messages[key];

const menu = document.querySelector("#menu");
const sidebar = document.querySelector("#navigation");
const current = sidebar.querySelector("[aria-current]");
if (current.offsetTop > sidebar.clientHeight - 80) sidebar.scrollTop = current.offsetTop - 100;

function toggleMenu(open) {
  menu.setAttribute("aria-expanded", String(open));
  sidebar.classList.toggle("open", open);
  document.querySelector("main").inert = open;
  document.querySelector("aside").inert = open;
  if (open) current.focus();
  else menu.focus();
}
window.matchMedia("(max-width: 850px)").onchange = () => {
  if (sidebar.classList.contains("open")) toggleMenu(false);
};
menu.onclick = () => toggleMenu(!sidebar.classList.contains("open"));

const copy = document.querySelector("#copy");
const status = copy.querySelector("span");
let reset;
copy.onclick = async () => {
  clearTimeout(reset);
  try {
    const response = await fetch(copy.dataset.source);
    if (!response.ok) throw new Error();
    await navigator.clipboard.writeText(await response.text());
    status.textContent = t("copied");
  } catch {
    const link = document.createElement("a");
    link.href = copy.dataset.source;
    link.textContent = t("open");
    copy.replaceWith(link);
    link.focus();
    return;
  }
  reset = setTimeout(() => { status.textContent = t("copy"); }, 2000);
};

const input = dialog.querySelector("input");
const results = document.querySelector("#results");
const search = document.querySelector("#search");
if (!/Mac|iPhone|iPad/.test(navigator.platform)) search.querySelector("kbd").textContent = "Ctrl K";
let sections;
let failed = false;

function showMessage(message, title) {
  const line = document.createElement("p");
  if (title) {
    const heading = document.createElement("strong");
    heading.textContent = title;
    line.append(heading);
  }
  line.append(message);
  results.replaceChildren(line);
}

// Default lowercasing expands İ to two code points. Keep UTF-16 offsets
// aligned with the original text used for snippets and highlights.
function searchText(text) {
  return text.replaceAll("İ", "i").toLowerCase();
}

function renderResults() {
  const query = searchText(input.value.trim());
  if (!sections || !query) {
    showMessage(failed ? t("retry") : sections ? t("prompt") : t("loading"));
    return;
  }

  const terms = query.split(/\s+/);
  const matches = [];
  for (const section of sections) {
    const title = searchText(section.title);
    const heading = searchText(section.heading);
    const body = searchText(section.text);
    const score = terms.map((word) => heading.includes(word) ? 5 : title.includes(word) ? 3 : body.includes(word) ? 1 : 0);
    if (score.includes(0)) continue;
    const bonus = heading === query ? 20 : heading.includes(query) ? 10 : body.includes(query) ? 4 : 0;
    matches.push({ section, score: score.reduce((a, b) => a + b) + bonus });
  }
  results.replaceChildren();
  if (!matches.length) showMessage(t("hint"), t("empty"));
  for (const { section } of matches.sort((a, b) => b.score - a.score).slice(0, 20)) {
    const link = document.createElement("a");
    link.href = section.url;
    link.textContent = section.heading;
    const context = document.createElement("small");
    const body = section.text;
    const lower = searchText(body);
    const match = lower.includes(query) ? query : terms.find((term) => lower.includes(term));
    const position = match ? lower.indexOf(match) : -1;
    const start = position > 35 ? body.lastIndexOf(" ", position - 35) + 1 : 0;
    const limit = Math.max(start + 130, position + (match?.length ?? 0));
    const boundary = body.indexOf(" ", limit);
    const stop = boundary < 0 ? body.length : boundary;
    if (section.title !== section.heading) context.append(section.title + (body ? " · " : ""));
    if (start) context.append("…");
    if (match) {
      const mark = document.createElement("mark");
      const end = position + match.length;
      mark.textContent = body.slice(position, end);
      context.append(body.slice(start, position), mark, body.slice(end, stop));
    } else {
      context.append(body.slice(0, stop));
    }
    if (body.length > stop) context.append("…");
    link.append(context);
    results.append(link);
  }
}

search.onclick = async () => {
  if (sidebar.classList.contains("open")) toggleMenu(false);
  failed = false;
  dialog.showModal();
  input.select();
  renderResults();
  if (!sections) {
    try {
      const response = await fetch(searchIndex);
      if (!response.ok) throw new Error();
      sections = await response.json();
      renderResults();
    } catch {
      failed = true;
      showMessage(t("retry"));
    }
  }
};

input.oninput = renderResults;
dialog.querySelector("#close").onclick = () => dialog.close();
dialog.onclick = (event) => {
  if (event.target === dialog || event.target.closest("a")) dialog.close();
};
document.addEventListener("keydown", (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
    event.preventDefault();
    if (dialog.open) dialog.close();
    else search.click();
  } else if (dialog.open) {
    const active = document.activeElement;
    if (event.key === "Enter" && active === input) results.querySelector("a")?.click();
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      if (event.key === "ArrowDown") (active.nextElementSibling?.matches("a") ? active.nextElementSibling : results.firstElementChild)?.focus();
      else (active.previousElementSibling ?? input).focus();
    }
  } else if (event.key === "Escape" && sidebar.classList.contains("open")) toggleMenu(false);
});

const links = [...document.querySelectorAll("aside nav a")];
const headings = links.map((link) => document.getElementById(decodeURIComponent(link.hash.slice(1))));
let selected;
function trackHeading() {
  const active = links[headings.findLastIndex((heading) => heading.getBoundingClientRect().top <= 115)];
  if (active === selected) return;
  selected?.removeAttribute("aria-current");
  active?.setAttribute("aria-current", "location");
  if (active) {
    const aside = active.closest("aside");
    if (active.offsetTop < aside.scrollTop || active.offsetTop + active.offsetHeight > aside.scrollTop + aside.clientHeight) {
      aside.scrollTop = active.offsetTop - aside.clientHeight / 2;
    }
  }
  selected = active;
}
window.addEventListener("scroll", trackHeading, { passive: true });
trackHeading();
