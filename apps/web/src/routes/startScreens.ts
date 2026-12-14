import type { RouteComponent } from "@tanstack/react-router";
import type { roleStartView } from "../workspace-session/selectors";

type StartView = ReturnType<typeof roleStartView>;

/**
 * The screen modules of the views a member can start on: their routes load them, and Settings draws the member's
 * start page behind its dialog when its address is loaded directly.
 */
export const START_SCREEN_LOADERS: Record<StartView, () => Promise<{ default: RouteComponent }>> = {
  overview: () => import("./screens/OverviewScreen"),
  "my-work": () => import("./screens/MyWorkScreen"),
  engagements: () => import("./screens/EngagementsScreen"),
  findings: () => import("./screens/FindingsScreen"),
  "assigned-policies": () => import("./screens/AssignedPoliciesScreen"),
};
