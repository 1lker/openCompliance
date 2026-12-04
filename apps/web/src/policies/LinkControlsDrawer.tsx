import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlApiError, listControls, type Control } from "../controls/transport";
import { newRequestId } from "../framework-packs/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { linkPolicyControls, type PolicyControlLink } from "./linksTransport";
import type { Policy } from "./transport";

export type LinkStart = {
  /** The policy to link; the drawer asks for one when absent. */
  policyId?: string;
  /** Controls chosen when the drawer opens. */
  controlIds: string[];
  /** Controls already linked to the policy, which cannot be chosen again. */
  linked?: ReadonlySet<string>;
};

/**
 * Links a policy to the controls it supports. Controls are chosen by title with search; requirements follow
 * through each control's framework mappings.
 */
export default function LinkControlsDrawer({ access, policies, start, isOpen, onClose, onLinked, onScopeFailure }: {
  access: WorkspaceAccess;
  /** Policies to choose from when the start names none. */
  policies: Policy[];
  start: LinkStart;
  isOpen: boolean;
  onClose: () => void;
  onLinked: (links: PolicyControlLink[]) => void;
  onScopeFailure: (failure: unknown) => boolean;
}) {
  const [controls, setControls] = useState<Control[]>();
  const [nextBefore, setNextBefore] = useState<string | null>(null);
  const [loadError, setLoadError] = useState(false);
  const [policyId, setPolicyId] = useState<string>();
  const [chosen, setChosen] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const request = useRef<{ key: string; id: string } | undefined>(undefined);
  const lifetime = useRef<AbortController | null>(null);

  async function load(before: string | null) {
    const signal = lifetime.current?.signal;
    if (!signal) return;
    setLoadError(false);
    try {
      const page = await listControls(access, before, bounded(signal));
      if (signal.aborted) return;
      setControls((current) => [...(before ? current ?? [] : []), ...page.controls]);
      setNextBefore(page.nextBefore);
    } catch (failure) {
      if (!signal.aborted && !onScopeFailure(failure)) setLoadError(true);
    }
  }

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    lifetime.current = controller;
    setPolicyId(start.policyId);
    setChosen(start.controlIds);
    setError("");
    request.current = undefined;
    void load(null);
    return () => controller.abort();
  }, [isOpen]);

  const linked = start.linked ?? new Set<string>();
  const fixedPolicy = start.policyId !== undefined;
  const policyOptions = policies.filter((policy) => policy.retiredAt === null)
    .map((policy) => ({ value: policy.id, label: policy.title }));
  const controlOptions = (controls ?? []).map((control) => ({
    value: control.id, label: control.title, disabled: linked.has(control.id),
    description: linked.has(control.id) ? "Already linked to this policy" : undefined,
  }));
  const missing = !policyId ? "Choose a policy." : chosen.length === 0 ? "Choose at least one control." : "";
  const dirty = (!fixedPolicy && policyId !== start.policyId) || chosen.join() !== start.controlIds.join();

  async function submit() {
    const signal = lifetime.current?.signal;
    if (!signal || !policyId || chosen.length === 0 || busy) return;
    const key = `${policyId}:${[...chosen].sort().join(",")}`;
    if (request.current?.key !== key) request.current = { key, id: newRequestId() };
    setBusy(true);
    setError("");
    try {
      const links = await linkPolicyControls(access, policyId, chosen, request.current.id, bounded(signal));
      request.current = undefined;
      onLinked(links);
    } catch (failure) {
      if (onScopeFailure(failure)) return;
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "control_already_linked") setError("One of these controls is already linked to the policy. Reload and choose again.");
      else if (code === "policy_retired") setError("This policy is retired. Choose another policy.");
      else setError("Could not link the policy. Try again.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <FormDrawer isOpen={isOpen} title="Link policy" size="wide" isDirty={dirty}
      subtitle="The policy counts for the requirements these controls are mapped to."
      onClose={onClose} onSubmit={() => void submit()} submitLabel="Link policy" isSubmitting={busy}
      disabledReason={missing || undefined} error={error || undefined}>
      {loadError && (
        <Banner status="error" role="alert" title="Could not load controls."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void load(null)} />} />
      )}
      {!fixedPolicy && (
        <Selector label="Policy" options={policyOptions} value={policyId} onChange={(value) => setPolicyId(value ?? undefined)}
          hasSearch isDisabled={busy} placeholder="Choose a policy" emptyText="No policies yet." width="100%" />
      )}
      <MultiSelector label="Controls" options={controlOptions} value={chosen} onChange={setChosen}
        hasSearch searchPlaceholder="Search controls by title" isDisabled={busy || !controls} isLoading={!controls && !loadError}
        placeholder={controls ? "Choose controls" : "Loading controls"} width="100%" />
      {nextBefore && <Button label="Load more controls" variant="ghost" onClick={() => void load(nextBefore)} />}
    </FormDrawer>
  );
}
