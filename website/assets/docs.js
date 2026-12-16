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
    status.textContent = "Copied";
  } catch {
    const link = document.createElement("a");
    link.href = copy.dataset.source;
    link.textContent = "Open Markdown";
    copy.replaceWith(link);
    link.focus();
    return;
  }
  reset = setTimeout(() => { status.textContent = "Copy as Markdown"; }, 2000);
};

const dialog = document.querySelector("dialog");
const input = dialog.querySelector("input");
const results = document.querySelector("#results");
const search = document.querySelector("#search");
if (!/Mac|iPhone|iPad/.test(navigator.platform)) search.querySelector("kbd").textContent = "Ctrl K";
let sections;

function renderResults() {
  const query = input.value.trim().toLowerCase();
  if (!sections || !query) {
    results.textContent = sections ? "Search by topic, command or setting." : "Loading documentation…";
    return;
  }

  const terms = query.split(/\s+/);
  const matches = [];
  for (const section of sections) {
    const title = section.title.toLowerCase();
    const heading = section.heading.toLowerCase();
    const body = section.text.toLowerCase();
    const score = terms.map((word) => heading.includes(word) ? 5 : title.includes(word) ? 3 : body.includes(word) ? 1 : 0);
    if (score.includes(0)) continue;
    const bonus = heading === query ? 20 : heading.includes(query) ? 10 : body.includes(query) ? 4 : 0;
    matches.push({ section, score: score.reduce((a, b) => a + b) + bonus });
  }
  results.replaceChildren();
  if (!matches.length) results.textContent = "No matching sections. Try a shorter search.";
  for (const { section } of matches.sort((a, b) => b.score - a.score).slice(0, 20)) {
    const link = document.createElement("a");
    link.href = section.url;
    link.textContent = section.heading;
    const context = document.createElement("small");
    const position = section.text.toLowerCase().indexOf(terms.at(-1));
    const start = Math.max(0, position - 35);
    context.textContent = section.title + (section.text ? " · " + (start ? "…" : "") + section.text.slice(start, start + 130) : "");
    link.append(context);
    results.append(link);
  }
}

search.onclick = async () => {
  if (sidebar.classList.contains("open")) toggleMenu(false);
  dialog.showModal();
  input.select();
  renderResults();
  if (!sections) {
    try {
      const response = await fetch("/assets/search.json");
      if (!response.ok) throw new Error();
      sections = await response.json();
      renderResults();
    } catch {
      results.textContent = "Search unavailable. Reopen search to retry.";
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
    if (event.key === "Enter" && active === input) results.firstElementChild?.click();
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
