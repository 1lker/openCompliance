import { DEFAULT_ACTIVITY_FILTERS, type ActivityQueryFilters } from "../activity/filters";
import { activityKeys } from "../activity/useWorkspaceActivity";
import type { WorkspaceAccess } from "../api";

/** Home lists what changed in the program; sign-ins and a member's own notification choices stay in the Activity log. */
export const HOME_ACTIVITY_FILTERS: ActivityQueryFilters = {
  ...DEFAULT_ACTIVITY_FILTERS,
  leaveOutKinds: ["signed_in", "member_notifications_changed"],
};

/** The one page of activity Home shows; a change Home must show at once invalidates exactly this key. */
export const homeRecentActivityKey = (access: WorkspaceAccess) => activityKeys.page(access, null, HOME_ACTIVITY_FILTERS);
