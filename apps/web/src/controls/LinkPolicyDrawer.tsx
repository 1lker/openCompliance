import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { packKeys } from "../framework-packs/queries";
import { linkPolicyControls, listPolicyChoices, type PolicyControlLink } from "../policies/linksTransport";
import PolicyStatus, { PolicyNextReview } from "../policies/PolicyStatus";
import { invalidateLinkReads, policyLinkKeys, useLinkQuery } from "../policies/queries";
import { apiErrorCode } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { FormDrawer, FormDrawerFooterContent } from "../ui/overlay/FormDrawer";
import { personName } from "../ui/Person";
import {
  RecordPicker, SelectionTray, usePickerSelection, type PickerRecord, type TrayItem,
} from "../ui/pickers/RecordPicker";
import { MissingNote, useMissingInput } from "../ui/forms/useMissingInput";

/**
 * Links one or more workspace policies to a control in place, through the same policy-control
 * linking endpoint Policies uses.
 */
export default function LinkPolicyDrawer({
  access,
  controlId,
  controlTitle,
  linkedPolicyIds,
  isOpen,
  onClose,
  onLinked,
  onScopeFailure,
}: {
  access: WorkspaceAccess;
  controlId: string;
  controlTitle?: string;
  linkedPolicyIds: ReadonlySet<string>;
  isOpen: boolean;
  onClose: () => void;
  onLinked: (links: PolicyControlLink[]) => void;
  onScopeFailure: (failure: unknown) => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const queryClient = useQueryClient();
  const [search, setSearch] = useState("");
  const { selectedIds, selectedSet, setSelectedIds, toggleOne, toggleMany, removeKey, clear } = usePickerSelection();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const requests = useRef(new Map<string, string>());
  const lifetime = useRef<AbortController | null>(null);

  const policies = useLinkQuery(
    policyLinkKeys.policyChoices(access),
    (signal) => listPolicyChoices(access, signal),
    onScopeFailure,
    isOpen,
  );
  const linkMutation = useMutation({
    mutationFn: ({ policyId, requestId, signal }: { policyId: string; requestId: string; signal: AbortSignal }) =>
      linkPolicyControls(access, policyId, [controlId], requestId, signal),
    onSuccess: (created, { policyId }) => Promise.all([
      invalidateLinkReads(queryClient, access, policyId, created),
      queryClient.invalidateQueries({ queryKey: packKeys.all(access) }),
    ]),
  });

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    lifetime.current = controller;
    setSearch("");
    clear();
    setError("");
    requests.current.clear();
    return () => controller.abort();
  }, [clear, isOpen]);

  const availablePolicies = useMemo(
    () => (policies.data ?? []).filter((policy) => policy.retiredAt === null && !linkedPolicyIds.has(policy.id)),
    [linkedPolicyIds, policies.data],
  );
  const byId = useMemo(
    () => new Map(availablePolicies.map((policy) => [policy.id, policy])),
    [availablePolicies],
  );
  const needle = search.trim().toLowerCase();
  const visiblePolicies = useMemo(
    () => availablePolicies.filter((policy) => {
      if (!needle) return true;
      const owner = policy.owner ? personName(policy.owner) : "";
      return `${policy.title} ${owner}`.toLowerCase().includes(needle);
    }),
    [availablePolicies, needle],
  );

  const pickerRecords: PickerRecord[] = useMemo(() => visiblePolicies.map((policy) => ({
    key: policy.id,
    title: policy.title,
    kind: policy.owner ? personName(policy.owner) : "",
    result: <PolicyStatus state={policy.currentState} revision={policy.currentRevision} />,
    date: <PolicyNextReview policy={policy} />,
  })), [visiblePolicies]);

  const trayItems: TrayItem[] = useMemo(() => selectedIds.map((policyId) => {
    const policy = byId.get(policyId);
    return {
      key: policyId,
      label: policy?.title ?? policyId,
      onRemove: () => removeKey(policyId),
    };
  }), [byId, removeKey, selectedIds]);

  async function submit() {
    const signal = lifetime.current?.signal;
    if (!signal || selectedIds.length === 0 || busy) return;
    setBusy(true);
    setError("");
    const createdAll: PolicyControlLink[] = [];
    const remaining = [...selectedIds];
    try {
      for (const policyId of selectedIds) {
        const requestId = requests.current.get(policyId) ?? createRequestId();
        requests.current.set(policyId, requestId);
        const created = await linkMutation.mutateAsync({
          policyId,
          requestId,
          signal: withRequestTimeout(signal),
        });
        if (signal.aborted) return;
        requests.current.delete(policyId);
        createdAll.push(...created);
        const idx = remaining.indexOf(policyId);
        if (idx >= 0) remaining.splice(idx, 1);
      }
      onLinked(createdAll);
    } catch (failure) {
      if (signal.aborted || policies.rejectScope(failure)) return;
      if (createdAll.length > 0) setSelectedIds(remaining);
      const code = apiErrorCode(failure);
      if (code === "control_already_linked") setError(t("thisPolicyIsAlreadyLinkedToTheControl"));
      else if (code === "policy_retired") setError(t("thisPolicyIsRetiredChooseAnotherPolicy"));
      else setError(t("couldNotLinkThePolicyTryAgain"));
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }

  const loading = policies.status === "loading" && !policies.data;
  const loadError = policies.status === "error" ? t("couldNotLoadPolicies") : undefined;
  const hasAnyActivePolicy = (policies.data ?? []).some((policy) => policy.retiredAt === null);
  const submitLabel = selectedIds.length > 1 ? t("link1Policies", { value: formatCount(selectedIds.length) }) : t("linkPolicy");
  const blocked = selectedIds.length === 0 && !loading && !loadError && policies.data && availablePolicies.length === 0
    ? hasAnyActivePolicy ? t("allActivePoliciesAreAlreadyLinkedToThis") : t("noPoliciesYet")
    : undefined;

  const { showMissing, missingStatus } = useMissingInput(selectedIds.length === 0 ? ["policies", t("chooseAtLeastOnePolicy")] : null, isOpen);
  return (
    <FormDrawer
      isOpen={isOpen}
      title={t("linkPolicy")}
      subtitle={controlTitle}
      size="wide"
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={submitLabel}
      isSubmitting={busy}
      isSubmitDisabled={loading}
      onMissing={showMissing} disabledReason={blocked}
      isDirty={selectedIds.length > 0}
      error={error || undefined}
    >
      <RecordPicker
        label={t("policies")}
        columns={{ record: t("policy"), result: t("status"), date: t("nextReview") }}
        records={pickerRecords}
        selectedKeys={selectedSet}
        count={selectedIds.length}
        onToggle={toggleOne}
        onToggleAll={toggleMany}
        search={search}
        onSearch={setSearch}
        searchLabel={t("searchPolicies")}
        searchDescription={t("matchesPolicyTitleOrOwnerPressEnterTo")}
        loading={loading}
        error={loadError}
        onRetry={policies.refetch}
        hasMore={false}
        loadingMore={false}
        onLoadMore={() => undefined}
        isDisabled={busy}
        emptyText={hasAnyActivePolicy
          ? t("allActivePoliciesAreAlreadyLinkedToThis")
          : t("noPoliciesYetCreateAPolicyInPolicies")}
        noMatchText={t("noPoliciesMatchThisSearch")}
      />
      <MissingNote status={missingStatus("policies")} />
      <FormDrawerFooterContent>
        <SelectionTray items={trayItems} count={selectedIds.length} isDisabled={busy} />
      </FormDrawerFooterContent>
    </FormDrawer>
  );
}
