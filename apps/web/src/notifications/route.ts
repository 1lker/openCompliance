import { workspaceHref } from "../routes/paths";
import { deliveryStatuses, type DeliveryStatus } from "./transport";

/** The Notifications delivery log position kept in the URL: status filter and page cursor. */
export type NotificationsRoute = {
  status: DeliveryStatus | null;
  after: string | null;
};

const VALID_AFTER = /^[1-9][0-9]*$/;

function isDeliveryStatus(value: string | null): value is DeliveryStatus {
  return value !== null && (deliveryStatuses as readonly string[]).includes(value);
}

/** Reads the notifications status filter and page cursor from a workspace view search string. */
export function parseNotificationsRoute(search: string): NotificationsRoute {
  const params = new URLSearchParams(search);
  const rawStatus = params.get("status");
  const rawAfter = params.get("after");
  return {
    status: isDeliveryStatus(rawStatus) ? rawStatus : null,
    after: rawAfter !== null && VALID_AFTER.test(rawAfter) ? rawAfter : null,
  };
}

/** Builds the workspace view search string (`?view=notifications&...`) for `onNavigateSearch`. */
export function notificationsSearch({ status, after }: NotificationsRoute): string {
  const params = new URLSearchParams({ view: "notifications" });
  if (status) params.set("status", status);
  if (after) params.set("after", after);
  return `?${params}`;
}

/** Builds the path URL (`/notifications?...`) for links such as `Pagination`. */
export function notificationsHref({ status, after }: NotificationsRoute): string {
  const params = new URLSearchParams();
  if (status) params.set("status", status);
  if (after) params.set("after", after);
  return workspaceHref("notifications", params);
}
