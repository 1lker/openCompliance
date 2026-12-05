import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { shouldRetry } from "../data/queryClient";
import { ControlApiError, listControls, type Control } from "../controls/transport";
import { newRequestId } from "../framework-packs/transport";
import { bounded, isScopeFailure } from "../program-scope/useScopeRecords";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { linkPolicyControls, listPolicyChoices, type PolicyControlLink } from "./linksTransport";
import { invalidateLinkReads, policyLinkKeys, useLinkQuery } from "./queries";

export type LinkStart = {
  /** The policy to link; the drawer asks for one when absent. */
  policyId?: string;
  /** Controls chosen when the drawer opens, named by title even before their page of controls is loaded. */
  controls: Pick<Control, "id" | "title">[];
  /** Controls already linked to the policy, which cannot be chosen again. */
  linked?: ReadonlySet<string>;
};

/**
 * Links a policy to the controls it supports. Controls are chosen by title with search; requirements follow
 * through each control's framework mappings.
 */
export default function LinkControlsDrawer({ access, start, isOpen, onClose, onLinked, onScopeFailure }: {
  access: WorkspaceAccess;
  start: LinkStart;
  isOpen: boolean;
  onClose: () => void;
  onLinked: (links: PolicyControlLink[]) => void;
  onScopeFailure: (failure: unknown) => boolean;
}) {
  const queryClient = useQueryClient();
  const [policyId, setPolicyId] = useState<string>();
  const [chosen, setChosen] = useState<string[]>([]);
  const [error, setError] = useState("");
  const request = useRef<{ key: string; id: string } | undefined>(undefined);
  const lifetime = useRef<AbortController | null>(null);
  const fixedPolicy = start.policyId !== undefined;
  const startIds = start.controls.map((control) => control.id);

  const controls = useInfiniteQuery({
    queryKey: policyLinkKeys.controlChoices(access),
    queryFn: ({ pageParam, signal }) => listControls(access, pageParam, bounded(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
    enabled: isOpen,
    retry: (failureCount, failure) => !isScopeFailure(failure) && shouldRetry(failureCount, failure),
  });
  const policies = useLinkQuery(policyLinkKeys.policyChoices(access), (signal) => listPolicyChoices(access, signal),
    onScopeFailure, isOpen && !fixedPolicy);
  const link = useMutation({
    mutationFn: ({ policy, controlIds, requestId, signal }: { policy: string; controlIds: string[]; requestId: string; signal: AbortSignal }) =>
      linkPolicyControls(access, policy, controlIds, requestId, signal),
    onSuccess: (links, { policy }) => invalidateLinkReads(queryClient, access, policy, links),
  });

  const controlFailure = controls.error;
  useLayoutEffect(() => {
    if (controlFailure) onScopeFailure(controlFailure);
  }, [controlFailure, onScopeFailure]);

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    lifetime.current = controller;
    setPolicyId(start.policyId);
    setChosen(startIds);
    setError("");
    request.current = undefined;
    link.reset();
    return () => controller.abort();
  }, [isOpen]);

  const loaded = controls.data?.pages.flatMap((page) => page.controls) ?? [];
  const known = [...start.controls.filter(({ id }) => !loaded.some((control) => control.id === id)), ...loaded];
  const loadError = controls.isError && !isScopeFailure(controls.error);
  const linked = start.linked ?? new Set<string>();
  const policyOptions = (policies.data ?? []).filter((policy) => policy.retiredAt === null)
    .map((policy) => ({ value: policy.id, label: policy.title }));
  const controlOptions = known.map((control) => ({
    value: control.id, label: control.title, disabled: linked.has(control.id),
    description: linked.has(control.id) ? "Already linked to this policy" : undefined,
  }));
  const busy = link.isPending;
  const missing = !policyId ? "Choose a policy." : chosen.length === 0 ? "Choose at least one control." : "";
  const dirty = (!fixedPolicy && policyId !== start.policyId) || chosen.join() !== startIds.join();

  async function submit() {
    const signal = lifetime.current?.signal;
    if (!signal || !policyId || chosen.length === 0 || busy) return;
    const key = `${policyId}:${[...chosen].sort().join(",")}`;
    if (request.current?.key !== key) request.current = { key, id: newRequestId() };
    setError("");
    try {
      const links = await link.mutateAsync({ policy: policyId, controlIds: chosen, requestId: request.current.id, signal: bounded(signal) });
      request.current = undefined;
      onLinked(links);
    } catch (failure) {
      if (signal.aborted || onScopeFailure(failure)) return;
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "control_already_linked") setError("One of these controls is already linked to the policy. Reload and choose again.");
      else if (code === "policy_retired") setError("This policy is retired. Choose another policy.");
      else if (code === "too_many_controls") setError("Too many controls for one link. Choose fewer, then link the rest in a second step.");
      else setError("Could not link the policy. Try again.");
    }
  }

  return (
    <FormDrawer isOpen={isOpen} title="Link policy" size="wide" isDirty={dirty}
      subtitle="The policy counts for the requirements these controls are mapped to."
      onClose={onClose} onSubmit={() => void submit()} submitLabel="Link policy" isSubmitting={busy}
      disabledReason={missing || undefined} error={error || undefined}>
      {loadError && (
        <Banner status="error" role="alert" title="Could not load controls."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void controls.refetch()} />} />
      )}
      {policies.status === "error" && (
        <Banner status="error" role="alert" title="Could not load policies."
          endContent={<Button label="Retry" variant="secondary" onClick={policies.refetch} />} />
      )}
      {!fixedPolicy && (
        <Selector label="Policy" options={policyOptions} value={policyId} onChange={(value) => setPolicyId(value ?? undefined)}
          hasSearch isDisabled={busy || !policies.data} isLoading={!policies.data && policies.status !== "error"}
          placeholder={policies.data ? "Choose a policy" : "Loading policies"} emptyText="No policies yet." width="100%" />
      )}
      <MultiSelector label="Controls" options={controlOptions} value={chosen} onChange={setChosen} triggerDisplay="labels"
        hasSearch searchPlaceholder="Search controls by title" isDisabled={busy || !controls.data}
        isLoading={!controls.data && !loadError}
        placeholder={controls.data ? "Choose controls" : "Loading controls"} width="100%" />
      {controls.hasNextPage && (
        <Button label="Load more controls" variant="ghost" isLoading={controls.isFetchingNextPage}
          onClick={() => void controls.fetchNextPage()} />
      )}
    </FormDrawer>
  );
}
