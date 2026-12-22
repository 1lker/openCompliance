import { i18n } from "../i18n";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { formatCount } from "../ui/format";
import type { TicketDraft, TicketProvider } from "./transport";

/** Looks up the current language when a message is made, not when the module loads. */
export const ticketText = i18n.getFixedT(null, "evidence-connectors");

/** Longest ticket title, in characters: Jira's own limit (`TITLE_MAX` in `test_tickets.rs`). */
export const TICKET_TITLE_MAX = 255;
/** Longest ticket description, in characters (`DESCRIPTION_MAX` in `test_tickets.rs`). */
export const TICKET_DESCRIPTION_MAX = 10_000;

/** The tracker's product name, which no language translates. */
export const TICKET_PROVIDER_NAMES: Record<TicketProvider, string> = { linear: "Linear", jira: "Jira" };

function clipped(text: string, max: number): string {
  const characters = [...text];
  return characters.length <= max ? text : `${characters.slice(0, max - 1).join("")}…`;
}

/** The text the person starts from, in their language. They read and change it before anything is sent. */
export function draftedTicket(draft: TicketDraft, testUrl: string): { title: string; description: string } {
  const after = [ticketText("tickets.body.howToFix"), draft.howToFix, "", ticketText("tickets.body.test", { url: testUrl })].join("\n");
  const before = [draft.checks, "", ticketText("tickets.body.failing")].join("\n");
  let room = TICKET_DESCRIPTION_MAX - [...before, ...after].length;
  const rows: string[] = [];
  let left = draft.moreResults;
  for (const result of draft.failing) {
    const more = result.more > 0 ? ticketText("tickets.body.more", { amount: formatCount(result.more) }) : undefined;
    const found = [...result.resources, ...(more ? [more] : []), ...(result.detail ? [result.detail] : [])].join(", ");
    const row = `- ${result.name}${found ? `: ${found}` : ""}`;
    // The last lines and the count of what was left out always fit.
    if ([...row].length + ROOM_KEPT > room) {
      left += 1;
      continue;
    }
    room -= [...row].length + 1;
    rows.push(row);
  }
  if (left > 0) rows.push(`- ${ticketText("tickets.body.moreResults", { count: left, amount: formatCount(left) })}`);
  return {
    title: clipped(ticketText("tickets.body.title", { test: draft.title }), TICKET_TITLE_MAX),
    description: clipped([before, ...rows, "", after].join("\n"), TICKET_DESCRIPTION_MAX),
  };
}

/** Characters kept free for the line that counts the results left out. */
const ROOM_KEPT = 200;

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
