import { Button } from "@astryxdesign/core/Button";
import { Step, Stepper } from "@astryxdesign/core/Stepper";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { memberKeys } from "../members/queries";
import { listMembers } from "../members/transport";
import { firstOpenStep, programProfileQuery } from "../program-profile/transport";
import { workspaceHref } from "../routes/paths";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import WorkspaceLogoDialog from "../settings/WorkspaceLogoDialog";
import WorkspaceWebsiteDialog from "../settings/WorkspaceWebsiteDialog";
import { workspaceBrandQuery } from "../settings/workspaceBrand";
import { useIsCompact } from "../ui/breakpoints";
import { ActionLink, Actions, ContentStack, Region } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";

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

/** Whether this member sets the workspace up: the guide's steps are the administrator's to do. */
export function guidesFirstRun(access: WorkspaceAccess): boolean {
  return access.workspaceId !== "demo"
    && reachesSection(access, "renameWorkspace")
    && !lacksViewCapability(access, "program-profile")
    && !lacksViewCapability(access, "members");
}

/** Whether Home may show the guide to this member: it already opens the company profile, so the checklist does not. */
export function firstRunGuideShown(access: WorkspaceAccess): boolean {
  return guidesFirstRun(access) && !rememberedHidden(access);
}

/**
 * The guided first run (DESIGN.md pattern 3, multi-step setup and first run): what a new workspace's administrator
 * does first, in order. The company profile asks about the company and activates the frameworks it suggests; then
 * the website and logo; then the first invitations. Each step is done when the record says so, not when it was
 * clicked, and the guide leaves Home once all three are done or the administrator hides it.
 */
export default function FirstRunGuide({ access }: { access: WorkspaceAccess }) {
  const isWide = !useIsCompact();
  const [hidden, setHidden] = useState(() => rememberedHidden(access));
  const [editing, setEditing] = useState<"website" | "logo" | null>(null);
  const enabled = !hidden;
  const profile = useQuery({ ...programProfileQuery(access), enabled });
  const brand = useQuery({ ...workspaceBrandQuery(access), enabled });
  const members = useQuery({
    queryKey: memberKeys.page(access, "", null),
    queryFn: ({ signal }) => listMembers(access, null, withRequestTimeout(signal)),
    enabled,
  });
  if (hidden) return null;
  // A failed read leaves the guide out: the setup checklist below still names every step.
  if (profile.isError || brand.isError || members.isError) return null;

  const hide = () => {
    rememberHidden(access);
    setHidden(true);
  };
  const region = (children: ReactNode, busy = false) => (
    <Region
      title="Get started"
      headingId={HEADING_ID}
      aria-busy={busy || undefined}
      actions={<Button label="Hide" variant="ghost" onClick={hide} />}
    >
      {children}
    </Region>
  );
  if (!profile.isSuccess || !brand.isSuccess || !members.isSuccess) {
    return region(<RegionSkeleton label="Loading the first steps" rows={3} />, true);
  }

  const openProfileStep = firstOpenStep(profile.data);
  const done = [
    openProfileStep === undefined,
    brand.data.website !== null,
    members.data.members.length > 1 || members.data.nextAfter !== null,
  ];
  if (done.every(Boolean)) {
    rememberHidden(access);
    return null;
  }
  const active = done.findIndex((step) => !step);
  const steps: { label: string; body: string; action: ReactNode }[] = [
    {
      label: "Company profile and frameworks",
      body: "Answer a few questions about the company. The answers suggest the frameworks to activate.",
      action: (
        <ActionLink href={workspaceHref("program-profile")}
          label={profile.data === null ? "Start profile" : openProfileStep ? "Continue profile" : "Open profile"} />
      ),
    },
    {
      label: "Website and logo",
      body: "Members see them in Settings. The logo is optional.",
      action: (
        <Actions>
          <Button label={brand.data.website ? "Change website" : "Add website"} variant="secondary"
            onClick={() => setEditing("website")} />
          <Button label={brand.data.logo ? "Change logo" : "Add logo"} variant="secondary"
            onClick={() => setEditing("logo")} />
        </Actions>
      ),
    },
    {
      label: "Invite people",
      body: "Add the people who own controls, policies and evidence. Each gets a sign-in link.",
      action: <ActionLink href={workspaceHref("members")} label="Invite people" />,
    },
  ];

  return (
    <>
      {region(
        <ContentStack>
          <Stepper activeStep={active} label="First steps" orientation={isWide ? "horizontal" : "vertical"}>
            {steps.map((step, index) => (
              <Step key={step.label} step={index} label={step.label} status={done[index] ? "success" : undefined}>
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
            <ContentStack>
              <Text as="p" color="secondary">{steps[active].body}</Text>
              {steps[active].action}
            </ContentStack>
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
