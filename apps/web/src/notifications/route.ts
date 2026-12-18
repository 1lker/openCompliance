import { workspaceHref } from "../routes/paths";
import { deliveryStatuses, type DeliveryStatus } from "./transport";

/** The Notifications delivery log position kept in the URL: status filter and page cursor. */
export type NotificationsRoute = {
  q?: string;
  destination?: string;
  status: DeliveryStatus | null;
  after: string | null;
};

const VALID_AFTER = /^[1-9][0-9]*$/;
const MAX_AFTER = "9223372036854775807";

function isDeliveryStatus(value: string | null): value is DeliveryStatus {
  return value !== null && (deliveryStatuses as readonly string[]).includes(value);
}

function isValidAfter(value: string | null): value is string {
  if (value === null || !VALID_AFTER.test(value)) return false;
  return value.length < MAX_AFTER.length || (value.length === MAX_AFTER.length && value <= MAX_AFTER);
}

/** Reads the notifications status filter and page cursor from a workspace view search string. */
export function parseNotificationsRoute(search: string): NotificationsRoute {
  const params = new URLSearchParams(search);
  const rawStatus = params.get("status");
  const rawAfter = params.get("after");
  return {
    q: params.get("q") ?? "",
    destination: params.get("destination") ?? "",
    status: isDeliveryStatus(rawStatus) ? rawStatus : null,
    after: isValidAfter(rawAfter) ? rawAfter : null,
  };
}

/** Builds the workspace view search string (`?view=notifications&...`) for `onNavigateSearch`. */
export function notificationsSearch({ status, after, q, destination }: NotificationsRoute): string {
  const params = new URLSearchParams({ view: "notifications" });
  if (q) params.set("q", q);
  if (destination) params.set("destination", destination);
  if (status) params.set("status", status);
  if (after) params.set("after", after);
  return `?${params}`;
}

/** Builds the path URL (`/notifications?...`) for links such as `Pagination`. */
export function notificationsHref({ status, after, q, destination }: NotificationsRoute): string {
  const params = new URLSearchParams();
  if (q) params.set("q", q);
  if (destination) params.set("destination", destination);
  if (status) params.set("status", status);
  if (after) params.set("after", after);
  return workspaceHref("notifications", params);
}
