import { i18n } from "../i18n";
import english from "../i18n/en/shell-home.json";
import { formatCount } from "../ui/format";
import type { InboxItem } from "./transport";

const t = i18n.getFixedT(null, "shell-home");

// The inbox API stores a rendered digest line, not the record title separately.
// Only unwrap the known template for that event. Preserve custom and older lines.
function headline(key: keyof typeof english.headline, line: string) {
  const [before, after] = english.headline[key].split("{{title}}");
  if (before === undefined || after === undefined || !line.startsWith(before) || !line.endsWith(after)) return;
  const title = line.slice(before.length, line.length - after.length);
  if (title) return t(`headline.${key}`, { title });
}

export function inboxTitle({ event, title, linkPath }: InboxItem): string {
  if (event === "assignment" && linkPath.startsWith("/audits/questionnaires?questionnaire=")) {
    return t("inbox.trustQuestionnaire");
  }
  if (i18n.language === "en") return title;
  if (event === "connector_attention") {
    const revoked = headline("revoked", title);
    if (revoked) return revoked;
  }
  if (event === "check_failed") {
    const match = /^(\d+) checks failed(?: in (.+))?$/.exec(title);
    if (match) {
      const count = Number(match[1]);
      return t(match[2] ? "inbox.providerFailed" : "inbox.failed", { count, value: formatCount(count), provider: match[2] });
    }
  }
  if (event === "mention") {
    const match = /^(.+) mentioned you in a comment on the (control|policy|risk|vendor|test|record|evidence request for) (.+)\.$/.exec(title);
    if (match) return t(`mention.${match[2]!.replaceAll(" ", "_")}`, { author: match[1], title: match[3] });
  }
  if (event === "work_digest") {
    const match = /^(\d+) items due soon or overdue(?: and (\d+) updates?)? in your workspace\.$/.exec(title);
    if (match) {
      const value = formatCount(Number(match[1]));
      const count = Number(match[2]);
      return match[2] ? t("inbox.updates", { count, value, updates: formatCount(count) }) : t("inbox.digest", { value });
    }
  }
  return Object.hasOwn(english.headline, event)
    ? headline(event as keyof typeof english.headline, title) ?? title
    : title;
}
