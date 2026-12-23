import { i18n } from "../i18n";
import { testTitle } from "../i18n/testTitles";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { formatCount } from "../ui/format";
import type { TestTicket, TicketDraft, TicketProvider } from "./transport";

/** Looks up the current language when a message is made, not when the module loads. */
export const ticketText = i18n.getFixedT(null, "evidence-connectors");

/** Longest ticket title, in characters: Jira's own limit (`TITLE_MAX` in `test_tickets.rs`). */
export const TICKET_TITLE_MAX = 255;
/** Longest ticket description, in characters (`DESCRIPTION_MAX` in `test_tickets.rs`). */
export const TICKET_DESCRIPTION_MAX = 10_000;

/** The tracker's product name, which no language translates. */
export const TICKET_PROVIDER_NAMES: Record<TicketProvider, string> = { linear: "Linear", jira: "Jira" };

/** Whether the last ticket may still be open without anyone here knowing (`may_exist` in `test_tickets.rs`). */
export function mayStillExist(ticket: TestTicket): boolean {
  return ticket.state === "not_visible" || ticket.state === "unconfirmed" || ticket.state === "unfollowed";
}

function clipped(text: string, max: number): string {
  const characters = [...text];
  return characters.length <= max ? text : `${characters.slice(0, max - 1).join("")}…`;
}

/** Whether the draft holds a name or detail that may identify a person. */
export function mayIdentify(draft: TicketDraft): boolean {
  return draft.failing.some((result) => result.nameMayIdentify || result.mayIdentify.length > 0 || Boolean(result.detail));
}

/** What fails, one result to a line, in at most `room` characters. Without `names` it only counts whoever may be a person. */
function failingText(draft: TicketDraft, names: boolean, room: number): string {
  const rows: string[] = [];
  let left = draft.moreResults;
  let unnamed = 0;
  for (const result of draft.failing) {
    const named = names ? [...result.resources, ...result.mayIdentify] : result.resources;
    const uncounted = result.more + (names ? 0 : result.mayIdentify.length);
    const label = names || !result.nameMayIdentify ? result.name : undefined;
    const rest = uncounted === 0 ? undefined
      : ticketText(named.length > 0 ? "tickets.body.more" : "tickets.body.affected", { count: uncounted, amount: formatCount(uncounted) });
    const found = [...named, ...(rest ? [rest] : []), ...(names && result.detail ? [result.detail] : [])].join(", ");
    if (!label && !found) {
      unnamed += 1;
      continue;
    }
    const row = `- ${[label, found].filter(Boolean).join(": ")}`;
    // The last lines and the counts of what was left out always fit.
    if ([...row].length + ROOM_KEPT > room) {
      left += 1;
      continue;
    }
    room -= [...row].length + 1;
    rows.push(row);
  }
  if (unnamed > 0) rows.push(`- ${ticketText("tickets.body.unnamedResults", { count: unnamed, amount: formatCount(unnamed) })}`);
  if (left > 0) rows.push(`- ${ticketText("tickets.body.moreResults", { count: left, amount: formatCount(left) })}`);
  if (!names && mayIdentify(draft)) rows.push("", ticketText("tickets.body.namesLeftOut"));
  return rows.join("\n");
}

/**
 * The text the person starts from, in their language. They read and change it before anything is sent. It leaves out
 * what may identify a person; `failing` is the part of the description that says who, in both forms, so the drawer can
 * put one in place of the other.
 */
export function draftedTicket(draft: TicketDraft, testUrl: string) {
  const after = [ticketText("tickets.body.howToFix"), draft.howToFix, "", ticketText("tickets.body.test", { url: testUrl })].join("\n");
  const before = [draft.checks, "", ticketText("tickets.body.failing")].join("\n");
  const room = TICKET_DESCRIPTION_MAX - [...before, ...after].length;
  const failing = { counted: failingText(draft, false, room), named: failingText(draft, true, room) };
  return {
    title: clipped(ticketText("tickets.body.title", { test: testTitle(draft.title) }), TICKET_TITLE_MAX),
    description: clipped([before, failing.counted, "", after].join("\n"), TICKET_DESCRIPTION_MAX),
    failing,
  };
}

/** Characters kept free for the lines that count or explain what was left out. */
const ROOM_KEPT = 500;

/** What a refused request says, by the server's error code. */
export function ticketFailure(failure: unknown, provider: TicketProvider, fallback: "save" | "open"): string {
  const name = TICKET_PROVIDER_NAMES[provider];
  switch (apiErrorCode(failure)) {
    case "tracker_key_refused":
      return ticketText("tickets.failure.key", { name });
    case "tracker_issue_refused":
      return ticketText("tickets.failure.issue", { name });
    case "tracker_unavailable":
      return ticketText("tickets.failure.unavailable", { name });
    case "ticket_already_open":
      return ticketText("tickets.failure.alreadyOpen");
    case "ticket_may_exist":
      return ticketText("tickets.failure.mayExist");
    case "tracker_site_unknown":
      return ticketText("tickets.failure.site");
    case "test_not_failing":
      return ticketText("tickets.failure.notFailing");
    case "tickets_not_connected":
      return ticketText("tickets.failure.notConnected");
    case "connector_unavailable":
      return ticketText("connectors.thisServerDoesNotConnectRealAccounts");
    case "encryption_not_configured":
      return ticketText("connectors.theServerHasNoEncryptionSecretSo");
    case "invalid_request":
      return ticketText(fallback === "save" ? "tickets.failure.account" : "tickets.failure.text");
    case "ticket_outcome_unknown":
      return ticketText("tickets.failure.unknown", { name });
    default:
      if (fallback === "save" || isAuthError(failure)) return ticketText("tickets.failure.notSaved");
      // No answer came back, so the ticket may have been created.
      return ticketText("tickets.failure.unknown", { name });
  }
}
