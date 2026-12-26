import { englishMessage, i18n } from "../i18n";
import { formatCount, formatDate } from "../ui/format";
import { providerDisplay } from "../connectors/providerDisplay";
import { vendorSignalSummary } from "../vendors/signalSummary";
import type { InboxItem } from "./transport";
import { testTitle } from "../i18n/testTitles";

const t = i18n.getFixedT(null, "shell-home");
/** The words an event is told in, here and in the emails the server writes. */
const notice = i18n.getFixedT(null, "notices");

// The inbox API stores a rendered digest line, not the record title separately.
// Only unwrap the known template for that event. Preserve custom and older lines.
function headlineSubject(key: string, line: string) {
  const [before, after] = (englishMessage("notices", `headline.${key}`) ?? "").split("{{title}}");
  if (before === undefined || after === undefined || !line.startsWith(before) || !line.endsWith(after)) return;
  return line.slice(before.length, line.length - after.length) || undefined;
}

/** The lines whose title is a check's: the server writes it in English. */
const isCheckHeadline = (key: string) => key === "check_failed" || key === "check_undecided";

function headline(key: string, line: string) {
  const title = headlineSubject(key, line);
  if (title) return notice(`headline.${key}`, { title: isCheckHeadline(key) ? testTitle(title) : title });
}

const PROVIDER_FAILED = /^(\d+) checks failed(?: in (.+))?$/;
const PROVIDER_UNDECIDED = /^(\d+) checks have insufficient evidence(?: in (.+))?$/;

/** Whether an event of a collection run is about checks it could not decide, which did not fail. */
export function isUndecided({ title }: InboxItem): boolean {
  return PROVIDER_UNDECIDED.test(title) || headlineSubject("check_undecided", title) !== undefined;
}

/** Whether the line of a failed check, or of several from one source, says that they failed. */
export function saysFailed({ event, title, accessEnded }: InboxItem): boolean {
  return event === "check_failed" && !accessEnded
    && (PROVIDER_FAILED.test(title) || headlineSubject("check_failed", title) !== undefined);
}

/** How many checks an item stands for: the server writes one item for the checks of one source and result. */
export function checkCount({ title }: InboxItem): number {
  return Number((PROVIDER_FAILED.exec(title) ?? PROVIDER_UNDECIDED.exec(title))?.[1] ?? 1);
}

/** The connector an event is about, for its logo. The item stores no provider, only the name in its line. */
export function inboxConnector({ event, title }: InboxItem): string | undefined {
  const name = event === "check_failed" ? (PROVIDER_FAILED.exec(title) ?? PROVIDER_UNDECIDED.exec(title))?.[2]
    : event === "connector_attention" ? headlineSubject("revoked", title) ?? headlineSubject("connector_attention", title)
    : event === "collection_incomplete" ? headlineSubject("collection_incomplete", title)
    : undefined;
  if (!name) return;
  return Object.entries(providerDisplay).find(([, { label }]) => label === name)?.[0];
}

/** A check's own name, for a list whose heading already says what its checks came to. */
export function runCheckName(item: InboxItem): string {
  const name = headlineSubject("check_failed", item.title) ?? headlineSubject("check_undecided", item.title);
  return name ? testTitle(name) : inboxTitle(item);
}

/** The ISO date of a day the server wrote in English, such as 5 Jan 2027. */
const isoDay = (day: string) => new Date(`${day} UTC`).toISOString().slice(0, "2027-01-05".length);

/** What the headline of an event with a consequence says. Its line, which the server writes in English, may hold both. */
function consequential({ event, title }: Pick<InboxItem, "event" | "title">): { title?: string; date: string } | undefined {
  if (event === "trust_center_proof_expiring" || event === "trust_center_proof_expired") {
    const match = /^Trust Center proof (?:was )?valid until (\d+ \w+ \d{4}): (.+)\. (?:After that day|Your Trust Center now) /.exec(title);
    if (match) return { title: match[2], date: formatDate(isoDay(match[1]!)) };
  }
  if (event === "backup_overdue") {
    const match = /^No nightly backup has finished since (\d+ \w+ \d{4})$/.exec(title);
    if (match) return { date: formatDate(isoDay(match[1]!)) };
  }
}

/** What follows from the event, for the reading pane: its title says only what happened. */
export function inboxConsequence(item: InboxItem): string | undefined {
  return !item.accessEnded && consequential(item) ? notice(`consequence.${item.event}`) : undefined;
}

export function inboxTitle({ event, title, linkPath, accessEnded }: InboxItem): string {
  if (accessEnded) return t("inbox.accessEnded");
  if (event === "assignment" && linkPath.startsWith("/audits/questionnaires?questionnaire=")) {
    return t("inbox.trustQuestionnaire");
  }
  const told = consequential({ event, title });
  if (told) return notice(`headline.${event}`, told);
  if (i18n.language === "en") return title;
  if (event === "connector_attention") {
    const revoked = headline("revoked", title);
    if (revoked) return revoked;
  }
  if (event === "returned_for_changes") {
    const unassigned = headline("returned_unassigned", title);
    if (unassigned) return unassigned;
  }
  if (event === "finding_reported") {
    for (const outcome of ["finding_confirmed", "finding_resolved", "finding_still_open", "finding_inconclusive"]) {
      const reported = headline(outcome, title);
      if (reported) return reported;
    }
  }
  if (event === "engagement_access") {
    // Older stored lines carry the day as 2027-01-05, newer ones as 5 Jan 2027.
    const opens = /^You were invited to an audit that opens on (?:(\d{4}-\d{2}-\d{2})|(\d+ \w+ \d{4}))$/.exec(title);
    if (opens) return notice("headline.engagement_invited", { date: formatDate(opens[1] ?? isoDay(opens[2]!)) });
  }
  if (event === "check_failed") {
    const match = PROVIDER_FAILED.exec(title);
    if (match) {
      const count = Number(match[1]);
      return notice(match[2] ? "batch.providerFailed" : "batch.failed", { count, value: formatCount(count), provider: match[2] });
    }
    const undecided = PROVIDER_UNDECIDED.exec(title);
    if (undecided) {
      const count = Number(undecided[1]);
      return notice(undecided[2] ? "batch.providerUndecided" : "batch.undecided", { count, value: formatCount(count), provider: undecided[2] });
    }
    const single = headline("check_undecided", title);
    if (single) return single;
  }
  if (event === "assignment") {
    const match = /^You were assigned (\d+) items$/.exec(title);
    if (match) return notice("batch.assigned", { value: formatCount(Number(match[1])) });
  }
  if (event === "approval_requested" && linkPath.startsWith("/trust-center?section=access")) {
    const count = Number(/^(\d+) new access requests in the Trust Center$/.exec(title)?.[1] ?? 1);
    return notice("batch.trustAccess", { count, value: formatCount(count) });
  }
  if ((event === "approval_requested" || event === "approval_decided") && /^\/policies\/\d+\?tab=exceptions$/.test(linkPath)) {
    const exception = headline(event === "approval_requested" ? "policy_exception_asked" : "policy_exception_decided", title);
    if (exception) return exception;
  }
  if (event === "approval_requested" || event === "policy_approval_requested") {
    const match = /^Your approval is asked for (\d+) items$/.exec(title);
    if (match) return notice("batch.approvals", { value: formatCount(Number(match[1])) });
  }
  if (event === "mention") {
    const match = /^(.+) mentioned you in a comment on the (control|policy|risk|vendor|test|record|evidence request for) (.+)\.$/.exec(title);
    if (match) return notice(`mention.${match[2]!.replaceAll(" ", "_")}`, { author: match[1], title: match[3] });
  }
  if (event === "comment_reply") {
    const match = /^(.+) replied in your comment thread on the (control|policy|risk|vendor|test|record|evidence request for) (.+)\.$/.exec(title);
    if (match) return notice(`reply.${match[2]!.replaceAll(" ", "_")}`, { author: match[1], title: match[3] });
  }
  if (event === "vendor_signal_changed") {
    const vendors = /^Public signals changed for (\d+) vendors$/.exec(title);
    if (vendors) return notice("batch.vendorSignals", { value: formatCount(Number(vendors[1])) });
    const change = title.lastIndexOf(": ");
    return change < 0 ? title : `${title.slice(0, change)}: ${vendorSignalSummary(title.slice(change + 2))}`;
  }
  if (event === "policy_exception_ending") {
    const match = /^An exception to (.+) ends after (\d+ \w+ \d{4})$/.exec(title);
    if (match) return notice(`headline.${event}`, { title: match[1], date: formatDate(isoDay(match[2]!)) });
  }
  if (event === "work_digest") {
    const match = /^(\d+) items? due soon or overdue(?: and (\d+) updates?)? in your workspace\.$/.exec(title);
    if (match) {
      const items = Number(match[1]);
      const value = formatCount(items);
      if (!match[2]) return t("inbox.digest", { count: items, value });
      const count = Number(match[2]);
      return t(items === 1 ? "inbox.oneItemAndUpdates" : "inbox.updates", { count, value, updates: formatCount(count) });
    }
  }
  return headline(event, title) ?? title;
}
