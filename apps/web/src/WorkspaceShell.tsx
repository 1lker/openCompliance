import { useId, useState, type MouseEvent, type ReactNode } from "react";
import AboutDialog from "./about/AboutDialog";
import type { WorkspaceAccess } from "./api";
import { AppearanceMenu, AppearanceMenuItems, useAppearance } from "./appearance";
import { providerOfScreen } from "./connectors/providerDisplay";
import ExampleWorkspaceTag from "./example-roles/ExampleWorkspaceTag";
import { useExampleIdentity, useExampleRoster } from "./example-roles/useExampleRoster";
import { workspaceHref } from "./routes/paths";
import { AccountMenu } from "./ui/AccountMenu";
import { useDocumentTitle } from "./ui/documentTitle";
import { ShellPageContext } from "./ui/layout/PageContext";
import { PublicRailDockSlot, SignedRailDockSlot, WorkspaceShellFrame } from "./ui/layout/WorkspaceShellFrame";
import type { MarkRef } from "./ui/marks/manifest";
import {
  publicViewKeys,
  resolveWorkflowNavGroups,
  roleLabels,
  startHref,
  viewIcons,
  viewLabel,
  views,
  workflowNavGroups,
  type View,
} from "./workspace-nav";

export { resolveWorkflowNavGroups, views, workflowNavGroups };

function WorkspaceRailDock({
  access,
  roleLabel,
  onOpenAbout,
  onSignOut,
  signOutBusy,
}: {
  access: WorkspaceAccess;
  roleLabel: string;
  onOpenAbout: () => void;
  onSignOut: () => void;
  signOutBusy: boolean;
}) {
  const { isExampleWorkspace, displayName } = useExampleIdentity(access);
  const roles = useExampleRoster(false);
  const { appearance, setAppearance } = useAppearance();
  const person = displayName ? { id: access.memberId, displayName } : null;
  const switchRole =
    isExampleWorkspace && roles.state.kind === "ready" && roles.state.roster.workspaceId === access.workspaceId
      ? {
          currentId: access.memberId,
          options: roles.state.roster.members.map((member) => ({
            id: member.memberId,
            displayName: member.displayName,
            roleLabel: roleLabels[member.role],
          })),
          pending: roles.pendingMemberId !== null,
          onSelect: (memberId: string) => {
            if (roles.state.kind !== "ready") return;
            const member = roles.state.roster.members.find((candidate) => candidate.memberId === memberId);
            if (member && member.memberId !== access.memberId) roles.switchTo(member);
          },
        }
      : undefined;

  return (
    <SignedRailDockSlot
      renderAccountMenu={({ compactRail, isInDrawer }) => (
        <AccountMenu
          person={person}
          role={roleLabel}
          isExampleWorkspace={isExampleWorkspace}
          workspaceTag={isExampleWorkspace ? <ExampleWorkspaceTag /> : undefined}
          layout={compactRail ? "collapsed" : "rail"}
          submenuPresentation={isInDrawer ? "drill-in" : "adaptive"}
          switchRole={switchRole}
          appearanceContent={<AppearanceMenuItems appearance={appearance} onChange={setAppearance} />}
          onAbout={onOpenAbout}
          onSignOut={onSignOut}
          signOutBusy={signOutBusy}
        />
      )}
    />
  );
}

/** The dock of the read-only shell no one is signed in to: Appearance and About, no identity and no Sign out. */
function PublicRailDock({ onOpenAbout }: { onOpenAbout: () => void }) {
  const { appearance, setAppearance } = useAppearance();
  return (
    <PublicRailDockSlot
      onOpenAbout={onOpenAbout}
      renderAppearance={({ compactRail }) => compactRail ? (
        <AppearanceMenu
          appearance={appearance}
          onChange={setAppearance}
          alignment="start"
          placement="end"
          isIconOnly
        />
      ) : (
        <AppearanceMenu
          appearance={appearance}
          onChange={setAppearance}
          alignment="start"
          placement="above"
          dockAction
          showIcon
        />
      )}
    />
  );
}

export default function WorkspaceShell({
  view,
  access,
  onSignOut,
  signOutBusy = false,
  actions,
  description,
  banners,
  hasOwnHeader = false,
  onNavigate,
  children,
}: {
  view?: View;
  access?: WorkspaceAccess;
  onSignOut?: () => void;
  signOutBusy?: boolean;
  actions?: ReactNode;
  description?: string;
  /** Shell-level notices rendered inside the active `Page`'s content, right after the page header. */
  banners?: ReactNode;
  /** The content renders its own PageHeader, as a record detail does with the record's name as its title. */
  hasOwnHeader?: boolean;
  onNavigate?: (event: MouseEvent) => void;
  children: ReactNode;
}) {
  const [aboutOpen, setAboutOpen] = useState(false);
  const pageHeadingId = useId();

  const navGroups = access ? resolveWorkflowNavGroups(access, view) : [];
  const publicLinks = !access ? publicViewKeys.map((key) => ({
    key,
    label: views[key].label,
    href: views[key].href,
    icon: viewIcons[key],
    isSelected: view === key,
  })) : undefined;
  const roleLabel = access ? roleLabels[access.role] : undefined;
  const headingHref = access ? startHref(access) : "/";

  const title = view === undefined ? "Page not found" : view === "github" ? "GitHub connection" : viewLabel(view, access);
  useDocumentTitle(title);

  const provider = view === undefined ? undefined : providerOfScreen(workspaceHref(view));
  const mark: MarkRef | undefined = provider
    ? { kind: "connector", id: provider }
    : view === "prowler-scans"
      ? { kind: "scanner", id: "prowler" }
      : undefined;

  const footer = access && roleLabel ? (
    <WorkspaceRailDock
      access={access}
      roleLabel={roleLabel}
      onOpenAbout={() => setAboutOpen(true)}
      onSignOut={onSignOut ?? (() => undefined)}
      signOutBusy={signOutBusy}
    />
  ) : (
    <PublicRailDock onOpenAbout={() => setAboutOpen(true)} />
  );

  return (
    <WorkspaceShellFrame
      headingHref={headingHref}
      publicLinks={publicLinks}
      navGroups={navGroups}
      footer={footer}
      onNavigate={onNavigate}
      overlays={aboutOpen ? <AboutDialog onClose={() => setAboutOpen(false)} /> : undefined}
    >
      <ShellPageContext.Provider
        value={{
          header: hasOwnHeader ? undefined : { title, headingId: pageHeadingId, mark, description, actions },
          banners,
        }}
      >
        {children}
      </ShellPageContext.Provider>
    </WorkspaceShellFrame>
  );
}
