import { createContext, useContext, type ReactNode } from "react";
import { useWorkspaceSession } from "../workspace-session/useWorkspaceSession";

/** The verified workspace session the shell and every routed screen render with. */
export type WorkspaceRouteSession = ReturnType<typeof useWorkspaceSession>;

const WorkspaceRouteContext = createContext<WorkspaceRouteSession | null>(null);

export function WorkspaceSessionProvider({ children }: { children: ReactNode }) {
  const session = useWorkspaceSession();
  return <WorkspaceRouteContext.Provider value={session}>{children}</WorkspaceRouteContext.Provider>;
}

/** Counts presses of the shell's "Add member" action; the members screen opens its dialog on each new count. */
export const MemberAddRequestContext = createContext(0);

export function useWorkspaceRoute(): WorkspaceRouteSession {
  const session = useContext(WorkspaceRouteContext);
  if (!session) throw new Error("Workspace screen rendered outside the workspace session");
  return session;
}
