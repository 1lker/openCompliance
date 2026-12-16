import { i18n } from "../i18n";
import { Button } from "@astryxdesign/core/Button";
import { Step, Stepper } from "@astryxdesign/core/Stepper";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { listMembers } from "../members/transport";
import { firstOpenStep, programProfileQuery } from "../program-profile/transport";
import { workspaceHref } from "../routes/paths";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import WorkspaceLogoDialog from "../settings/WorkspaceLogoDialog";
import WorkspaceWebsiteDialog from "../settings/WorkspaceWebsiteDialog";
import { workspaceBrandQuery } from "../settings/workspaceBrand";
import { useIsCompact } from "../ui/breakpoints";
import { ActionLink, Actions, ContentStack, Region, RowWithAction } from "../ui/layout";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";

const t = i18n.getFixedT(null, "shell-home");

const HEADING_ID = "home-first-run-heading";

/** This device remembers, per member, that the guide was finished or hidden, so Home does not hold space for it. */
function hiddenKey(access: WorkspaceAccess) {
  return `open-compliance.first-run-hidden:${sessionScopeKey(access).join("|")}`;
}

function rememberedHidden(access: WorkspaceAccess): boolean {
  try {
    return window.localStorage.getItem(hiddenKey(access)) === "true";
  } catch {
    return false;
  }
}

function rememberHidden(access: WorkspaceAccess) {
  try {
    window.localStorage.setItem(hiddenKey(access), "true");
  } catch {
    // Without storage the guide shows again on the next visit until its steps are done.
  }
}

/** Whether this member hid the guide on this device; Settings, Workspace offers it back. */
export function firstRunHidden(access: WorkspaceAccess): boolean {
  return rememberedHidden(access);
}

/** Brings the hidden guide back to Home on this device. */
export function showFirstRunAgain(access: WorkspaceAccess) {
  try {
    window.localStorage.removeItem(hiddenKey(access));
  } catch {
    // Without storage the guide was never remembered as hidden.
  }
}

/** The first page of the member directory, read apart from the Members screen's own pages: more than one member means someone was invited. */
function invitedQuery(access: WorkspaceAccess) {
  return {
    queryKey: ["first-run-invited", ...sessionScopeKey(access)] as const,
    queryFn: async ({ signal }: { signal: AbortSignal }) => {
      const directory = await listMembers(access, null, withRequestTimeout(signal));
      return directory.members.length > 1 || directory.nextAfter !== null;
    },
  };
}

/** Whether this member sets the workspace up: the guide's steps are the administrator's to do. */
export function guidesFirstRun(access: WorkspaceAccess): boolean {
  return access.workspaceId !== "demo"
    && reachesSection(access, "renameWorkspace")
    && !lacksViewCapability(access, "program-profile")
    && !lacksViewCapability(access, "members");
}


/**
 * The guided first run (DESIGN.md pattern 3, multi-step setup and first run): what a new workspace's administrator
 * does first, in order. The company profile asks about the company and activates the frameworks it suggests; then
 * the website and logo; then the first invitations. Each step is done when the record says so, not when it was
 * clicked: a profile with no open step, a website, and a directory with someone besides the administrator. Home shows
 * the guide under Needs attention only while a step is open, and not while its reads are still on the way, so a
 * workspace that is set up never sees it. Hiding it is remembered on this device; Settings, Workspace offers it back.
 */
export default function FirstRunGuide({ access }: { access: WorkspaceAccess }) {
  const isWide = !useIsCompact();
  const [hidden, setHidden] = useState(() => rememberedHidden(access));
  const [editing, setEditing] = useState<"website" | "logo" | null>(null);
  const enabled = !hidden;
  const profile = useQuery({ ...programProfileQuery(access), enabled });
  const brand = useQuery({ ...workspaceBrandQuery(access), enabled });
  const openProfileStep = profile.isSuccess ? firstOpenStep(profile.data) : undefined;
  // The directory is read only once the steps before it are done: until then the guide already has a step to show.
  const earlierDone = profile.isSuccess && openProfileStep === undefined && brand.isSuccess && brand.data.website !== null;
  const invited = useQuery({ ...invitedQuery(access), enabled: enabled && earlierDone });
  if (hidden) return null;
  // A failed read leaves the guide out: the setup checklist below still names every step.
  if (!profile.isSuccess || !brand.isSuccess || (earlierDone && !invited.isSuccess)) return null;

  const hide = () => {
    rememberHidden(access);
    setHidden(true);
  };
  const region = (children: ReactNode) => (
    <Region
      title={t("home.getStarted")}
      headingId={HEADING_ID}
      actions={<Button label={t("home.hide")} variant="ghost" onClick={hide} />}
    >
      {children}
    </Region>
  );
  const done = [openProfileStep === undefined, brand.data.website !== null, invited.data === true];
  const active = done.findIndex((step) => !step);
  if (active < 0) return null;
  const steps: { label: string; body: string; action: ReactNode }[] = [
    {
      label: t("home.companyProfileAndFrameworks"),
      body: t("home.answerAFewQuestionsAboutThe"),
      action: (
        <ActionLink href={workspaceHref("program-profile")}
          label={profile.data === null ? t("home.startProfile") : openProfileStep ? t("home.continueProfile") : t("home.openProfile")} />
      ),
    },
    {
      label: t("home.websiteAndLogo"),
      body: t("home.membersSeeThemInSettingsThe"),
      action: (
        <Actions>
          <Button label={brand.data.website ? t("home.changeWebsite") : t("home.addWebsite")} variant="secondary"
            onClick={() => setEditing("website")} />
          <Button label={brand.data.logo ? t("home.changeLogo") : t("home.addLogo")} variant="secondary"
            onClick={() => setEditing("logo")} />
        </Actions>
      ),
    },
    {
      label: t("home.invitePeople"),
      body: t("home.addThePeopleWhoOwnControls"),
      action: <ActionLink href={workspaceHref("members")} label={t("home.invitePeople")} />,
    },
  ];

  return (
    <>
      {region(
        <ContentStack>
          <Stepper activeStep={active} label={t("home.firstSteps")} orientation={isWide ? "horizontal" : "vertical"}>
            {steps.map((step, index) => (
              <Step key={step.label} step={index} label={step.label}>
                {index === active && !isWide && (
                  <ContentStack>
                    <Text as="p" color="secondary">{step.body}</Text>
                    {step.action}
                  </ContentStack>
                )}
              </Step>
            ))}
          </Stepper>
          {/* Side by side, the steps leave no room under each label, so the current step's words follow the row. */}
          {isWide && steps[active] && (
            <RowWithAction
              summary={<Text color="secondary">{steps[active].body}</Text>}
              action={steps[active].action}
            />
          )}
        </ContentStack>,
      )}
      <WorkspaceWebsiteDialog access={access} website={brand.data.website ?? ""} isOpen={editing === "website"}
        onClose={() => setEditing(null)} />
      <WorkspaceLogoDialog access={access} hasLogo={brand.data.logo !== null} isOpen={editing === "logo"}
        onClose={() => setEditing(null)} />
    </>
  );
}
