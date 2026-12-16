import { translate } from "../i18n/incidents-actions-registers";
import type { ViewTab } from "../ui/layout";
import { followUpsListRoute, incidentsRegisterHref, type IncidentsListMode, type IncidentsRegisterRoute } from "./route";

/** The route a list tab of Incidents opens: the same filters for incidents and exercises, the rest state for follow-ups. */
export function listTabRoute(route: IncidentsRegisterRoute, mode: IncidentsListMode): IncidentsRegisterRoute {
  if (mode === "follow-ups") return followUpsListRoute(route);
  return { ...route, mode, before: null, page: 1, peekId: null, openCreate: false, followUpStatus: "open", followUpOwner: null };
}

/**
 * The lists of Incidents: live incidents, exercises and, for a member who manages incidents, the follow-up items of
 * every closing review (the server lists those for program managers only).
 */
export function incidentListTabs(route: IncidentsRegisterRoute, canManage: boolean): ViewTab[] {
  const tab = (mode: IncidentsListMode, label: string): ViewTab => ({
    id: mode,
    label,
    href: incidentsRegisterHref(listTabRoute(route, mode)),
  });
  return [
    tab("incidents", translate("incidents")),
    tab("exercises", translate("exercises")),
    ...(canManage ? [tab("follow-ups", translate("followUps"))] : []),
  ];
}

export function isListMode(value: string): value is IncidentsListMode {
  return value === "incidents" || value === "exercises" || value === "follow-ups";
}
