import { i18n } from "./index";

const NAMESPACE = "test-titles";
/** A pull request check's title ends with the pull request's number: "Change approval #712". */
const NUMBERED_TITLE = /^(.+) (#\d+)$/;
const keyByTitle = new Map<string, string>();

function translated(title: string): string | undefined {
  if (keyByTitle.size === 0) {
    const english: Record<string, string> = i18n.getResourceBundle("en", NAMESPACE) ?? {};
    for (const [key, text] of Object.entries(english)) keyByTitle.set(text, key);
  }
  const key = keyByTitle.get(title);
  return key && i18n.t(key, { ns: NAMESPACE });
}

/**
 * A shipped test's title in the reader's language. The server sends titles in English, in the test catalogue and on
 * the checks and links that recorded one, so the English wording finds the translation. A title this release does not
 * know (a custom test, a script's check, another server version) is shown as it came.
 */
export function testTitle(title: string): string {
  if (i18n.language === "en") return title;
  const numbered = NUMBERED_TITLE.exec(title);
  const base = numbered?.[1] && translated(numbered[1]);
  return translated(title) ?? (base ? `${base} ${numbered[2]}` : title);
}
