import { useEffect, useSyncExternalStore } from "react";
import type { WorkspaceAccess } from "../api";
import { startHref } from "../workspace-nav";
import {
  loadExampleRoster,
  switchExampleRole,
  type ExampleRoster,
  type ExampleRosterMember,
} from "./transport";

/** A roster that cannot be read is treated like a deployment without the switch. */
export type ExampleRosterState =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "ready"; roster: ExampleRoster };

type Snapshot = {
  state: ExampleRosterState;
  pendingMemberId: string | null;
  failed: boolean;
};

export type ExampleRoleSwitch = Snapshot & {
  /** Enters `member`'s role and loads the page at `destination` (the role's start screen when none is given). */
  switchTo: (member: ExampleRosterMember, destination?: (access: WorkspaceAccess) => string) => void;
};

/** Marks a browser tab that entered a role through the example switch. */
const switchedWorkspaceKey = "open-compliance.example-workspace";

let snapshot: Snapshot = { state: { kind: "loading" }, pendingMemberId: null, failed: false };
let requested = false;
const listeners = new Set<() => void>();

function update(next: Partial<Snapshot>) {
  snapshot = { ...snapshot, ...next };
  for (const listener of listeners) listener();
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function requestRoster() {
  if (requested) return;
  requested = true;
  loadExampleRoster(new AbortController().signal).then(
    (roster) => update({ state: roster === null ? { kind: "unavailable" } : { kind: "ready", roster } }),
    () => update({ state: { kind: "unavailable" } }),
  );
}

function rememberSwitchedWorkspace(workspaceId: string) {
  try {
    window.sessionStorage.setItem(switchedWorkspaceKey, workspaceId);
  } catch {
    // Without storage the participant view simply omits the switch.
  }
}

function enteredThroughExampleSwitch(workspaceId: string): boolean {
  try {
    return window.sessionStorage.getItem(switchedWorkspaceKey) === workspaceId;
  } catch {
    return false;
  }
}

function switchTo(member: ExampleRosterMember, destination: (access: WorkspaceAccess) => string = startHref) {
  if (snapshot.pendingMemberId !== null || snapshot.state.kind !== "ready") return;
  const { workspaceId } = snapshot.state.roster;
  update({ pendingMemberId: member.memberId, failed: false });
  switchExampleRole(member.memberId).then(
    () => {
      rememberSwitchedWorkspace(workspaceId);
      window.location.assign(destination({ workspaceId, memberId: member.memberId, role: member.role }));
    },
    () => update({ pendingMemberId: null, failed: true }),
  );
}

/**
 * Shares one example roster read per page. Components that pass `load` start the read
 * once mounted; the others only reflect it, so a screen never reads the roster on its own.
 */
export function useExampleRoster(load: boolean): ExampleRoleSwitch {
  const current = useSyncExternalStore(subscribe, () => snapshot);
  useEffect(() => {
    if (load) requestRoster();
  }, [load]);
  return { ...current, switchTo };
}

/** Who the signed-in member is, as far as the example roster knows. */
export type ExampleIdentity = {
  isExampleWorkspace: boolean;
  displayName: string | null;
  /** True once the roster check has finished or is not applicable for this role. */
  settled: boolean;
};

/**
 * The example workspace and the signed-in member's display name, once the roster confirms
 * that `workspaceId` is the example workspace. Staff screens read the roster; a participant
 * screen reads only its own assignment routes, so it reads the roster only in a tab that
 * entered the participant role through the example switch.
 */
export function useExampleIdentity(access: WorkspaceAccess | undefined): ExampleIdentity {
  const shouldLoad = Boolean(
    access && (access.role !== "participant" || enteredThroughExampleSwitch(access.workspaceId)),
  );
  const { state } = useExampleRoster(shouldLoad);
  if (!access || !shouldLoad) {
    return { isExampleWorkspace: false, displayName: null, settled: true };
  }
  if (state.kind === "loading") {
    return { isExampleWorkspace: false, displayName: null, settled: false };
  }
  if (state.kind !== "ready" || state.roster.workspaceId !== access.workspaceId) {
    return { isExampleWorkspace: false, displayName: null, settled: true };
  }
  const member = state.roster.members.find((candidate) => candidate.memberId === access.memberId);
  return { isExampleWorkspace: true, displayName: member?.displayName ?? null, settled: true };
}
