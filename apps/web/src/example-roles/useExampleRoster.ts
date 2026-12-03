import { useCallback, useEffect, useState } from "react";
import {
  exampleStartHrefs,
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

export type ExampleRoleSwitch = {
  state: ExampleRosterState;
  pendingMemberId: string | null;
  failed: boolean;
  switchTo: (member: ExampleRosterMember) => void;
};

/**
 * Loads the example roster once `enabled` turns true (after the session is known) and
 * switches the session to a roster member.
 */
export function useExampleRoster(enabled: boolean): ExampleRoleSwitch {
  const [state, setState] = useState<ExampleRosterState>({ kind: "loading" });
  const [pendingMemberId, setPendingMemberId] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    if (!enabled || state.kind !== "loading") return;
    const controller = new AbortController();
    loadExampleRoster(controller.signal).then(
      (roster) => setState(roster === null ? { kind: "unavailable" } : { kind: "ready", roster }),
      () => {
        if (!controller.signal.aborted) setState({ kind: "unavailable" });
      },
    );
    return () => controller.abort();
  }, [enabled, state.kind]);

  const switchTo = useCallback((member: ExampleRosterMember) => {
    setPendingMemberId(member.memberId);
    setFailed(false);
    switchExampleRole(member.memberId).then(
      () => window.location.assign(exampleStartHrefs[member.role]),
      () => {
        setPendingMemberId(null);
        setFailed(true);
      },
    );
  }, []);

  return { state, pendingMemberId, failed, switchTo };
}
