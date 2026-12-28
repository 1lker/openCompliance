import { i18n } from "../i18n";
import { translate } from "../i18n/workspaceAdmin";
import { createPageReads } from "../ui/states/pageReads";

/**
 * The parts of Settings › Workspace that read on their own, in page order, with the name the page banner gives each.
 * Each section reports how its read stands and the page shows one banner for all of them (DESIGN.md 4.5).
 */
const workspaceReads = createPageReads(
  {
    get language() { return i18n.t("workspaceLanguage.part"); },
    get auth() { return translate("settings.methodPart"); },
    get brand() { return translate("settings.brandPart"); },
    get features() { return translate("areas.part"); },
    get roles() { return translate("settings.rolesPart"); },
    get drafting() { return translate("settings.draftPart"); },
    get testSelection() { return translate("testSelection.part"); },
    get sessions() { return translate("sessions.part"); },
    get periods() { return translate("periods.part"); },
    get setupCheck() { return translate("settings.setupPart"); },
    get signingKeys() { return translate("settings.keysPart"); },
    get restoreDrills() { return translate("settings.drillsPart"); },
  },
  {
    loadTitle: {
      get language() { return i18n.t("workspaceLanguage.loadError"); },
      get drafting() { return translate("settings.draftLoad"); },
      get testSelection() { return translate("testSelection.loadError"); },
      get sessions() { return translate("sessions.loadError"); },
      get periods() { return translate("periods.loadError"); },
      get auth() { return translate("settings.methodLoad"); },
      get brand() { return translate("settings.brandLoad"); },
      get features() { return translate("areas.loadError"); },
      get roles() { return translate("settings.rolesLoad"); },
      get setupCheck() { return translate("settings.setupLoad"); },
      get signingKeys() { return translate("settings.keysLoad"); },
      get restoreDrills() { return translate("settings.drillsLoad"); },
    },
    loadDescription: { get auth() { return translate("settings.retry"); } },
    refreshTitle: {
      get language() { return i18n.t("workspaceLanguage.refreshError"); },
      get drafting() { return translate("settings.draftRefresh"); },
      get testSelection() { return translate("testSelection.refreshError"); },
      get sessions() { return translate("sessions.refreshError"); },
      get periods() { return translate("periods.refreshError"); },
      get auth() { return translate("settings.methodRefresh"); },
      get brand() { return translate("settings.brandRefresh"); },
      get features() { return translate("areas.refreshError"); },
      get roles() { return translate("settings.rolesRefresh"); },
      get setupCheck() { return translate("settings.setupRefresh"); },
      get signingKeys() { return translate("settings.keysLoad"); },
      get restoreDrills() { return translate("settings.drillsLoad"); },
    },
    refreshDescription: {
      get signingKeys() { return translate("settings.previousPage"); },
      get restoreDrills() { return translate("settings.previousPage"); },
    },
  },
);


/** Collects how each part of Settings › Workspace stands, so the page can report failures once. */
export const WorkspaceReads = workspaceReads.Provider;
/** Tells the Workspace page how this section's read stands. */
export const useWorkspaceRead = workspaceReads.useRead;
/** The one failure banner for Settings › Workspace. */
export const WorkspaceReadsBanner = workspaceReads.Banner;
