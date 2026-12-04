import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { listPacks, type PackSummary } from "../framework-packs/transport";
import { listPolicies, type Policy } from "../policies/transport";
import { listScopeEntries, type ScopeEntry } from "../program-scope/transport";
import { isAuthError } from "./helpers";

type Choices = {
  status: "loading" | "ready" | "error";
  packs: PackSummary[];
  scopeEntries: Pick<ScopeEntry, "id" | "kind" | "name">[];
  policies: Policy[];
};

/** Every page of a register list, oldest page last. */
async function allPages<T>(page: (before: string | null) => Promise<{ items: T[]; nextBefore: string | null }>) {
  const items: T[] = [];
  let before: string | null = null;
  do {
    const next = await page(before);
    items.push(...next.items);
    before = next.nextBefore;
  } while (before !== null);
  return items;
}

/**
 * Framework packs recorded in the workspace, program scope entries and policies the operator can
 * name on a new engagement.
 */
export function useAssuranceChoices(access: WorkspaceAccess, onAuthFailure: (error?: ApiError) => void): Choices {
  const [choices, setChoices] = useState<Choices>({ status: "loading", packs: [], scopeEntries: [], policies: [] });
  const accessRef = useRef(access);
  accessRef.current = access;
  const onAuthFailureRef = useRef(onAuthFailure);
  onAuthFailureRef.current = onAuthFailure;
  useEffect(() => {
    const controller = new AbortController();
    const access = accessRef.current;
    void (async () => {
      try {
        const [packs, scope, policies] = await Promise.all([
          listPacks(access, controller.signal),
          allPages((before) => listScopeEntries(access, before, controller.signal)),
          allPages((before) => listPolicies(access, before, controller.signal)),
        ]);
        if (controller.signal.aborted) return;
        setChoices({
          status: "ready",
          packs: packs.filter((pack) => pack.recorded !== null),
          scopeEntries: scope,
          policies: policies.filter((policy) => policy.latestPublishedRevision !== null),
        });
      } catch (error: unknown) {
        if (controller.signal.aborted) return;
        if (isAuthError(error)) {
          onAuthFailureRef.current(error);
          return;
        }
        setChoices((previous) => ({ ...previous, status: "error" }));
      }
    })();
    return () => controller.abort();
  }, [access.workspaceId, access.memberId, access.role]);
  return choices;
}
