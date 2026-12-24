import { useTranslation } from "react-i18next";
import { Selector } from "@astryxdesign/core/Selector";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { apiErrorCode } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { PageFailure } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { ControlPicker, type NamedControl } from "../ui/pickers/ControlPicker";
import { linkPolicyControls, listPolicyChoices, type PolicyControlLink } from "./linksTransport";
import { invalidateLinkReads, policyLinkKeys, useLinkQuery } from "./queries";
import { useMissingInput } from "../ui/forms/useMissingInput";

export type LinkStart = {
  /** The policy to link; the drawer asks for one when absent. */
  policyId?: string;
  /** Controls chosen when the drawer opens, named by title before any search. */
  controls: NamedControl[];
  /** Controls already linked to the policy, which cannot be chosen again. */
  linked?: ReadonlySet<string>;
};

/**
 * Links a policy to the controls it supports. Controls are found by a search of the whole register; requirements
 * follow through each control's framework mappings.
 */
export default function LinkControlsDrawer({ access, start, isOpen, onClose, onLinked, onScopeFailure }: {
  access: WorkspaceAccess;
  start: LinkStart;
  isOpen: boolean;
  onClose: () => void;
  onLinked: (links: PolicyControlLink[]) => void;
  onScopeFailure: (failure: unknown) => boolean;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const queryClient = useQueryClient();
  const [policyId, setPolicyId] = useState<string>();
  const [chosen, setChosen] = useState<NamedControl[]>([]);
  const [error, setError] = useState("");
  const request = useRef<{ key: string; id: string } | undefined>(undefined);
  const lifetime = useRef<AbortController | null>(null);
  const fixedPolicy = start.policyId !== undefined;
  /** Opened from a policy it links controls, and from a control it links a policy: the title says the same as the button. */
  const actionLabel = fixedPolicy ? t("policies.linkControls") : t("policies.linkPolicy");
  const startIds = start.controls.map((control) => control.id);
  const chosenIds = chosen.map((control) => control.id);
  const policies = useLinkQuery(policyLinkKeys.policyChoices(access), (signal) => listPolicyChoices(access, signal),
    onScopeFailure, isOpen && !fixedPolicy);
  const link = useMutation({
    mutationFn: ({ policy, controlIds, requestId, signal }: { policy: string; controlIds: string[]; requestId: string; signal: AbortSignal }) =>
      linkPolicyControls(access, policy, controlIds, requestId, signal),
    onSuccess: (links, { policy }) => invalidateLinkReads(queryClient, access, policy, links),
  });

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    lifetime.current = controller;
    setPolicyId(start.policyId);
    setChosen(start.controls);
    setError("");
    request.current = undefined;
    link.reset();
    return () => controller.abort();
  }, [isOpen]);

  const linked = start.linked ?? new Set<string>();
  const policyOptions = (policies.data ?? []).filter((policy) => policy.retiredAt === null)
    .map((policy) => ({ value: policy.id, label: policy.title }));
  const busy = link.isPending;
  const dirty = (!fixedPolicy && policyId !== start.policyId) || chosenIds.join() !== startIds.join();

  async function submit() {
    const signal = lifetime.current?.signal;
    if (!signal || !policyId || chosen.length === 0 || busy) return;
    const key = `${policyId}:${[...chosenIds].sort().join(",")}`;
    if (request.current?.key !== key) request.current = { key, id: createRequestId() };
    setError("");
    try {
      const links = await link.mutateAsync({ policy: policyId, controlIds: chosenIds, requestId: request.current.id, signal: withRequestTimeout(signal) });
      request.current = undefined;
      onLinked(links);
    } catch (failure) {
      if (signal.aborted || onScopeFailure(failure)) return;
      const code = apiErrorCode(failure);
      if (code === "control_already_linked") setError(t("policies.duplicateLink"));
      else if (code === "policy_retired") setError(t("policies.thisPolicyIsRetiredChooseAnotherPolicy"));
      else if (code === "too_many_controls") setError(t("policies.tooManyControls"));
      else setError(t("policies.couldNotLinkThePolicyTryAgain"));
    }
  }

  const { showMissing, missingStatus } = useMissingInput(!policyId ? ["policy", t("policies.choosePolicyRequired")]
    : chosen.length === 0 ? ["controls", t("policies.chooseAtLeastOneControl")] : null, isOpen);
  return (
    <FormDrawer isOpen={isOpen} title={actionLabel} isDirty={dirty}
      onClose={onClose} onSubmit={() => void submit()} submitLabel={actionLabel} isSubmitting={busy}
      onMissing={showMissing} error={error || undefined}>
      <FormSection title={t("policies.controls")}
        description={t("policies.linkPolicyHint")}>
      {policies.status === "error" && (
        <PageFailure
          kind="load"
          title={t("policies.couldNotLoadPolicies")}
          onRetry={policies.refetch}
        />
      )}
      {!fixedPolicy && (
        <Selector label={t("policies.policy")} status={missingStatus("policy")} options={policyOptions} value={policyId} onChange={(value) => setPolicyId(value ?? undefined)}
          hasSearch isDisabled={busy || !policies.data} isLoading={!policies.data && policies.status !== "error"}
          placeholder={policies.data ? t("policies.chooseAPolicy") : t("policies.loadingPolicies")} emptyText={t("policies.noPoliciesMessage")} />
      )}
      <ControlPicker access={access} label={t("policies.controls")} isLabelHidden={fixedPolicy} status={missingStatus("controls")} isMultiple value={chosen} onChange={setChosen} isDisabled={busy}
        unavailableReason={(id) => (linked.has(id) ? t("policies.alreadyLinkedToThisPolicy") : undefined)}
        onAccessError={onScopeFailure} />
      </FormSection>
    </FormDrawer>
  );
}
