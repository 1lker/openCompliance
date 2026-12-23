import { fallbackLanguage } from "./i18n";
import words from "./start-failure.json";

type Words = { message: string; action: string };

/**
 * What the page says when its code or its words could not be read, instead of staying blank: one sentence and a button
 * that loads it again. It is drawn without React and its words come with the entry file, because either may be what is
 * missing.
 */
export function showStartFailure(container: HTMLElement, language: string) {
  const known: Record<string, Words | undefined> = words;
  const { message, action } = known[language] ?? words[fallbackLanguage];
  const page = document.createElement("main");
  page.className = "oc-start-failure";
  const text = document.createElement("h1");
  text.textContent = message;
  const reload = document.createElement("button");
  reload.type = "button";
  reload.textContent = action;
  reload.addEventListener("click", () => window.location.reload());
  page.append(text, reload);
  document.documentElement.lang = known[language] ? language : fallbackLanguage;
  container.replaceChildren(page);
}
