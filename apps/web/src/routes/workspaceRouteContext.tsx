import { createContext, useContext, useLayoutEffect, useMemo, useState, type ReactNode } from "react";
import type { NotificationsController } from "../notifications/useNotifications";
import type { useSetupCheck } from "../setup-check/useSetupCheck";
import { useWorkspaceSession } from "../workspace-session/useWorkspaceSession";

/** The verified workspace session the shell and every routed screen render with. */
export type WorkspaceRouteSession = ReturnType<typeof useWorkspaceSession>;

const WorkspaceRouteContext = createContext<WorkspaceRouteSession | null>(null);

type ActivitySessionState = {
  lastSessionKey: string | null;
  recordSessionKey: (sessionKey: string) => void;
};

const ActivitySessionContext = createContext<ActivitySessionState | null>(null);

export function WorkspaceSessionProvider({ children }: { children: ReactNode }) {
  const session = useWorkspaceSession();
  const [lastActivitySessionKey, setLastActivitySessionKey] = useState<string | null>(null);
  if ((session.notFound || session.view !== "activity") && lastActivitySessionKey !== null) {
    setLastActivitySessionKey(null);
  }
  const activitySession = useMemo<ActivitySessionState>(
    () => ({
      lastSessionKey: !session.notFound && session.view === "activity" ? lastActivitySessionKey : null,
      recordSessionKey: setLastActivitySessionKey,
    }),
    [lastActivitySessionKey, session.notFound, session.view],
  );
  return (
    <WorkspaceRouteContext.Provider value={session}>
      <ActivitySessionContext.Provider value={activitySession}>
        {children}
      </ActivitySessionContext.Provider>
    </WorkspaceRouteContext.Provider>
  );
}

/** Gives the screens under it a session of their own: the page Settings draws behind its dialog reads its own view. */
export function WorkspaceRouteSessionProvider({ value, children }: { value: WorkspaceRouteSession; children: ReactNode }) {
  return <WorkspaceRouteContext.Provider value={value}>{children}</WorkspaceRouteContext.Provider>;
}

export function useWorkspaceRoute(): WorkspaceRouteSession {
  const session = useContext(WorkspaceRouteContext);
  if (!session) throw new Error("Workspace screen rendered outside the workspace session");
  return session;
}

/** The session where there is one: a loading state drawn before the session is known reads `undefined`. */
export function useOptionalWorkspaceRoute(): WorkspaceRouteSession | undefined {
  return useContext(WorkspaceRouteContext) ?? undefined;
}

/**
 * Tracks the last committed Activity session scope while the workspace stays on `/settings/activity` across
 * loading unmount/remount cycles, cleared by the always-mounted session provider as soon as the
 * workspace leaves `/settings/activity`.
 */
export function useActivitySession(): ActivitySessionState {
  const activitySession = useContext(ActivitySessionContext);
  if (!activitySession) throw new Error("Activity screen rendered outside the workspace session");
  return activitySession;
}

/**
 * What the shell's page-header actions share with the screen they act on. Each request counts
 * presses of a header button; the screen opens its form (or runs its action) on each new count.
 */
export type ShellActions = {
  /**
   * An add member press the screen has not handled yet. It waits for the screen, so a press
   * before the screen has mounted still opens the dialog, and the screen clears it once handled.
   */
  memberAddRequested: boolean;
  onMemberAddHandled: () => void;
  apiTokenCreateRequest: number;
  /** The API tokens screen says whether its create action can open: the header button waits for it. */
  onApiTokenCreateReady: (ready: boolean) => void;
  /**
   * A control create press the screen has not handled yet. It waits for the screen, so a press
   * before the screen has mounted still opens the drawer, and the screen clears it once handled.
   */
  controlCreateRequested: boolean;
  onControlCreateHandled: () => void;
  /**
   * An engagement create press the screen has not handled yet. It waits for the screen, so a press
   * before the screen has mounted still opens the drawer, and the screen clears it once handled.
   */
  engagementCreateRequested: boolean;
  onEngagementCreateHandled: () => void;
  /**
   * A custom pack import press the Frameworks screen has not handled yet. It waits for the screen
   * and clears once handled, so loading never unmounts or drops the drawer.
   */
  packImportRequested: boolean;
  onPackImportHandled: () => void;
  /**
   * A starter controls press the Frameworks screen has not handled yet. It waits for the screen,
   * so a press before the screen has mounted still opens the flow, and the screen clears it once handled.
   */
  starterRequested: boolean;
  onStarterHandled: () => void;
  setupCheck: ReturnType<typeof useSetupCheck>;
  notifications: NotificationsController;
  onGoogleHeaderAction: (action: ReactNode) => void;
  onGoogleCloudHeaderAction: (action: ReactNode) => void;
  onSlackHeaderAction: (action: ReactNode) => void;
  onEmailDomainsHeaderAction: (action: ReactNode) => void;
  onAwsHeaderAction: (action: ReactNode) => void;
  onOktaHeaderAction: (action: ReactNode) => void;
  onRipplingHeaderAction: (action: ReactNode) => void;
  /** Whether the screen on show renders its own page header; the shell's header stands in until it does. */
  onOwnPageHeader: (owns: boolean) => void;
};

export const ShellActionsContext = createContext<ShellActions | null>(null);

export function useShellActions(): ShellActions {
  const actions = useContext(ShellActionsContext);
  if (!actions) throw new Error("Workspace screen rendered outside the workspace shell");
  return actions;
}

/** Hands the page header to the calling screen while `owns` holds, before the first paint, and back when it unmounts. */
export function useOwnPageHeader(owns: boolean) {
  const { onOwnPageHeader } = useShellActions();
  useLayoutEffect(() => {
    if (!owns) return;
    onOwnPageHeader(true);
    return () => onOwnPageHeader(false);
  }, [onOwnPageHeader, owns]);
}
