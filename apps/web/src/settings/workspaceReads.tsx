import { i18n } from "../i18n";
import { createPageReads } from "../ui/states/pageReads";

/**
 * The parts of Settings › Workspace that read on their own, in page order, with the name the page banner gives each.
 * Each section reports how its read stands and the page shows one banner for all of them (DESIGN.md 4.5).
 */
const workspaceReads = createPageReads(
  {
    auth: "sign-in method",
    brand: "website and logo",
    get language() { return i18n.t("workspaceLanguage.part"); },
    roles: "custom roles",
    drafting: "drafting settings",
    setupCheck: "the setup check",
    signingKeys: "signing keys",
    restoreDrills: "restore drills",
  },
  {
    loadTitle: {
      get language() { return i18n.t("workspaceLanguage.loadError"); },
      drafting: "Could not load drafting settings",
      auth: "Could not load sign-in method",
      brand: "Could not load the website and logo",
      roles: "Could not load custom roles",
      setupCheck: "Could not run the setup check",
      signingKeys: "Signing keys could not be loaded",
      restoreDrills: "Restore drills could not be loaded",
    },
    loadDescription: { auth: "Try again to check how this workspace signs members in." },
    refreshTitle: {
      get language() { return i18n.t("workspaceLanguage.refreshError"); },
      drafting: "Could not refresh drafting settings",
      auth: "Sign-in method could not be refreshed",
      brand: "Website and logo could not be refreshed",
      roles: "Custom roles could not be refreshed",
      setupCheck: "The setup check could not be refreshed",
      signingKeys: "Signing keys could not be loaded",
      restoreDrills: "Restore drills could not be loaded",
    },
    refreshDescription: {
      signingKeys: "Showing the last loaded page.",
      restoreDrills: "Showing the last loaded page.",
    },
  },
);


/** Collects how each part of Settings › Workspace stands, so the page can report failures once. */
export const WorkspaceReads = workspaceReads.Provider;
/** Tells the Workspace page how this section's read stands. */
export const useWorkspaceRead = workspaceReads.useRead;
/** The one failure banner for Settings › Workspace. */
export const WorkspaceReadsBanner = workspaceReads.Banner;
