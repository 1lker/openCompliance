import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { packsQuery } from "../framework-packs/queries";
import { firstOpenStep, programProfileQuery } from "../program-profile/transport";
import { homePath } from "../routes/paths";
import { sessionScopeKey } from "../shared/access";
import { workspaceBrandQuery } from "../settings/workspaceBrand";
import { ActionLink, Actions, Region, RowWithAction } from "../ui/layout";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";

const HEADING_ID = "home-first-run-heading";

/** The Home search parameter that opens the first sign-in flow over Home. */
export const SETUP_PARAM = "setup";
/** Home with the first sign-in flow open. */
export const setupHref = `${homePath}?${SETUP_PARAM}=1`;

/** Whether this Home address asks for the first sign-in flow. */
export function asksForSetup(search: string): boolean {
  return new URLSearchParams(search).get(SETUP_PARAM) === "1";
}

/** This device remembers, per member, that the setup was finished or hidden, so Home does not hold space for it. */
function hiddenKey(access: WorkspaceAccess) {
  return `open-compliance.first-run-hidden:${sessionScopeKey(access).join("|")}`;
}

/** This device remembers, per member, that the flow opened once, so Home opens it on its own only the first time. */
function openedKey(access: WorkspaceAccess) {
  return `open-compliance.first-run-opened:${sessionScopeKey(access).join("|")}`;
}

function remembered(key: string): boolean {
  try {
    return window.localStorage.getItem(key) === "true";
  } catch {
    // Without storage nothing is remembered: Home then never opens the flow on its own, and offers it instead.
    return true;
  }
}

function remember(key: string) {
  try {
    window.localStorage.setItem(key, "true");
  } catch {
    // Without storage the offer shows again on the next visit until the setup is done.
  }
}

/** This device remembers, per member, that Finish began and was not through yet. */
function finishingKey(access: WorkspaceAccess) {
  return `open-compliance.first-run-finishing:${sessionScopeKey(access).join("|")}`;
}

function forget(key: string) {
  try {
    window.localStorage.removeItem(key);
  } catch {
    // Without storage nothing was remembered.
  }
}

/** Finish writes one record after another: until it is through, Home leads back to the flow, also after a closed page. */
export function markSetupFinishing(access: WorkspaceAccess) {
  remember(finishingKey(access));
  forget(hiddenKey(access));
}

/** Whether Finish began on this device and did not get through. */
export function wasCutShort(access: WorkspaceAccess): boolean {
  try {
    return window.localStorage.getItem(finishingKey(access)) === "true";
  } catch {
    return false;
  }
}

export function hideFirstRun(access: WorkspaceAccess) {
  forget(finishingKey(access));
  remember(hiddenKey(access));
}

export function markFirstRunOpened(access: WorkspaceAccess) {
  remember(openedKey(access));
}

/** Whether this member hid the setup offer on this device; Settings, Workspace offers it back. */
export function firstRunHidden(access: WorkspaceAccess): boolean {
  try {
    return window.localStorage.getItem(hiddenKey(access)) === "true";
  } catch {
    return false;
  }
}

/** Brings the hidden setup offer back to Home on this device. */
export function showFirstRunAgain(access: WorkspaceAccess) {
  forget(hiddenKey(access));
}

/** Whether this member sets the workspace up: the first sign-in flow is the administrator's. */
export function guidesFirstRun(access: WorkspaceAccess): boolean {
  return access.workspaceId !== "demo"
    && reachesSection(access, "renameWorkspace")
    && !lacksViewCapability(access, "program-profile")
    && !lacksViewCapability(access, "members");
}

/**
 * Home's way into the first sign-in flow (DESIGN.md pattern 3, multi-step setup and first run). In a workspace where
 * nothing is set up yet (no company profile, no website, no active framework) Home opens the flow on its own, once
 * per member and device: that is the administrator's first sign-in. After that, while the company profile still has
 * an open step, Home offers the flow in one row; a workspace that is set up never sees it, and a failed read leaves
 * it out. A setup whose Finish was cut short is offered in the same row, also beside the setup checklist, until it is
 * finished or hidden. Hiding the row is remembered on this device; Settings, Workspace offers it back.
 */
export default function FirstRunGuide({ access, onOpen, isOfferShown = true, isCutShort = false }: {
  access: WorkspaceAccess;
  /** Opens the first sign-in flow over Home. */
  onOpen: () => void;
  /**
   * Whether Home shows the "Finish setting up" row. Home leaves it out while its setup checklist card names the same
   * steps; the flow still opens on its own on the administrator's first sign-in.
   */
  isOfferShown?: boolean;
  /** Finish was cut short on this device: the row shows although the company profile has no open step left. */
  isCutShort?: boolean;
}) {
  const { t } = useTranslation("onboarding");
  const [hidden, setHidden] = useState(() => firstRunHidden(access));
  const profile = useQuery({ ...programProfileQuery(access), enabled: !hidden });
  const untouched = profile.isSuccess && profile.data === null;
  // The other two reads decide only whether Home opens the flow itself, so they wait for a profile never started.
  const mayOpen = !hidden && untouched && !remembered(openedKey(access));
  const brand = useQuery({ ...workspaceBrandQuery(access), enabled: mayOpen });
  const packs = useQuery({ ...packsQuery(access), enabled: mayOpen });
  const opens = mayOpen && brand.isSuccess && brand.data.website === null
    && packs.isSuccess && !packs.data.some((pack) => pack.active);
  useEffect(() => {
    if (opens) onOpen();
  }, [opens, onOpen]);

  if (hidden || !profile.isSuccess || opens) return null;
  if (!isCutShort && (!isOfferShown || firstOpenStep(profile.data) === undefined)) return null;
  return (
    <Region
      title={t("resume.title")}
      headingId={HEADING_ID}
      actions={(
        <Button label={t("resume.hide")} variant="ghost" onClick={() => { hideFirstRun(access); setHidden(true); }} />
      )}
    >
      <RowWithAction
        summary={<Text color="secondary">{t(isCutShort ? "resume.cutShort" : "resume.body")}</Text>}
        action={<Actions><ActionLink href={setupHref} label={t(untouched ? "resume.start" : "resume.continue")} /></Actions>}
      />
    </Region>
  );
}
