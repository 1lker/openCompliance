import { i18n } from "../i18n";
import type { WorkspaceAccess } from "../api";
import { ConnectorRefusedBanner } from "../connector-return/ConnectorRefusedBanner";
import type { ConnectorReturn } from "../connector-return/connectorReturn";
import { Page, useIsInsidePage } from "../ui/layout";
import { FullPageState } from "../ui/states";
import { pageTypeForView } from "../WorkspaceFeedback";
import { viewLabel, views } from "../workspace-nav";
import { meets } from "../workspace-session/capabilities";
import { roleStartView } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";
import { useWorkspaceRoute } from "./workspaceRouteContext";
import { ActionLink } from "../ui/layout/ActionLink";

const t = i18n.getFixedT(null, "shell-home");


/**
 * The one refusal screen (DESIGN.md 4.5, "Denied"): a view the reader's role does not include, or a page whose
 * workspace scope no longer matches the reader's session. It keeps the page's own header (title, breadcrumbs) when a
 * `Page` already frames it, and otherwise draws the view's frame around it.
 */
export function ViewUnavailable({ access, view, refused, onRecheck, back }: {
  access: WorkspaceAccess;
  view: WorkspaceView;
  refused?: ConnectorReturn;
  /** The page's scope changed while it was open: offer `Recheck access`, which reads the session again. */
  onRecheck?: () => void;
  /** A record page's list (`Back to controls`), which takes the place of the role's start page as the way forward. */
  back?: { href: string; label: string };
}) {
  const insidePage = useIsInsidePage();
  const start = roleStartView(access);
  const startLink = view === start ? null : <ActionLink href={views[start].href} label={t("states.go", { page: viewLabel(start, access) })} />;
  const isAdmin = meets(access, "workspace_administration:workspace");
  const firstLine = onRecheck ? t("states.yourAccessToThisWorkspaceChanged") : t("states.yourRoleInThisWorkspaceDoes");
  const content = refused ? (
    <ConnectorRefusedBanner returned={refused} back={startLink} />
  ) : (
    <FullPageState
      kind="no-access"
      isAlert
      headingLevel={2}
      title={t("states.viewUnavailable")}
      description={isAdmin ? firstLine : t("states.guidance", { firstLine, admin: t("states.anAdministratorOfThisWorkspaceCan") })}
      onRecheck={onRecheck}
      parent={back}
      home={view === start ? undefined : { href: views[start].href, label: t("states.go", { page: viewLabel(start, access) }) }}
    />
  );
  return insidePage ? content : <Page type={pageTypeForView(view)}>{content}</Page>;
}

/**
 * A screen that may not show its content draws the shared refusal screen, never a state of its own (DESIGN.md 4.5).
 * `reason="scope"` (default): the read was refused for its workspace scope, so the session changed under the page;
 * it offers `Recheck access`, which reads the session again. `reason="role"`: the reader's role does not include the
 * view. Inside a `Page` it keeps that page's title and breadcrumbs.
 */
export function PageUnavailable({ reason = "scope", view, onRecheck, back }: {
  reason?: "scope" | "role";
  view?: WorkspaceView;
  /** A record page's list, offered instead of the role's start page. */
  back?: { href: string; label: string };
  /** Runs before the session is read again, for a page that first resets its own URL state. */
  onRecheck?: () => void;
} = {}) {
  const session = useWorkspaceRoute();
  if (!session.access) return null;
  const recheck = reason === "scope"
    ? () => {
      onRecheck?.();
      session.onAccessChange();
    }
    : undefined;
  return <ViewUnavailable access={session.access} view={view ?? session.view} onRecheck={recheck} back={back} />;
}
