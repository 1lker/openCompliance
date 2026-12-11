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
import { RecordPicker, SelectionTray, type PickerRecord, type TrayItem } from "../ui/pickers/RecordPicker";

/**
 * Links one or more workspace policies to a control in place, through the same policy-control
 * linking endpoint Policies uses.
 */
export default function LinkPolicyDrawer({
  access,
  controlId,
  linkedPolicyIds,
  isOpen,
  onClose,
  onLinked,
  onScopeFailure,
}: {
  access: WorkspaceAccess;
  controlId: string;
  linkedPolicyIds: ReadonlySet<string>;
  isOpen: boolean;
  onClose: () => void;
  onLinked: (links: PolicyControlLink[]) => void;
  onScopeFailure: (failure: unknown) => void;
}) {
  const queryClient = useQueryClient();
  const [search, setSearch] = useState("");
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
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
    setSelectedIds([]);
    setError("");
    requests.current.clear();
    return () => controller.abort();
  }, [isOpen]);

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
    kind: "Policy",
    reference: policy.owner ? personName(policy.owner) : undefined,
    result: <PolicyStatus state={policy.currentState} revision={policy.currentRevision} />,
    date: <PolicyNextReview policy={policy} />,
  })), [visiblePolicies]);

  const selectedSet = useMemo(() => new Set(selectedIds), [selectedIds]);
  const trayItems: TrayItem[] = useMemo(() => selectedIds.map((policyId) => {
    const policy = byId.get(policyId);
    return {
      key: policyId,
      label: policy?.title ?? policyId,
      onRemove: () => setSelectedIds((current) => current.filter((item) => item !== policyId)),
    };
  }), [byId, selectedIds]);

  function toggleOne(record: PickerRecord, checked: boolean) {
    setSelectedIds((current) => {
      if (checked) return current.includes(record.key) ? current : [...current, record.key];
      return current.filter((item) => item !== record.key);
    });
  }

  function toggleMany(rows: PickerRecord[], checked: boolean) {
    const keys = rows.map((row) => row.key);
    setSelectedIds((current) => {
      if (checked) {
        const next = [...current];
        for (const key of keys) {
          if (!next.includes(key)) next.push(key);
        }
        return next;
      }
      const removed = new Set(keys);
      return current.filter((item) => !removed.has(item));
    });
  }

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
      if (code === "control_already_linked") setError("This policy is already linked to the control. Reload and choose again.");
      else if (code === "policy_retired") setError("This policy is retired. Choose another policy.");
      else setError("Could not link the policy. Try again.");
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }

  const loading = policies.status === "loading" && !policies.data;
  const loadError = policies.status === "error" ? "Could not load policies." : undefined;
  const hasAnyActivePolicy = (policies.data ?? []).some((policy) => policy.retiredAt === null);
  const submitLabel = selectedIds.length > 1 ? `Link ${selectedIds.length} policies` : "Link policy";
  const missing = selectedIds.length === 0
    ? !loading && !loadError && policies.data && availablePolicies.length === 0
      ? hasAnyActivePolicy
        ? "All active policies are already linked to this control."
        : "No policies yet."
      : "Choose at least one policy."
    : "";

  return (
    <FormDrawer
      isOpen={isOpen}
      title="Link policy"
      subtitle="Counts for the requirements this control is mapped to."
      size="wide"
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={submitLabel}
      isSubmitting={busy}
      isSubmitDisabled={loading || selectedIds.length === 0}
      disabledReason={missing || undefined}
      isDirty={selectedIds.length > 0}
      error={error || undefined}
    >
      <RecordPicker
        label="Policies"
        columns={{ record: "Policy", result: "Status", date: "Next review" }}
        records={pickerRecords}
        selectedKeys={selectedSet}
        count={selectedIds.length}
        onToggle={toggleOne}
        onToggleAll={toggleMany}
        search={search}
        onSearch={setSearch}
        searchLabel="Search policies"
        searchDescription="Matches policy title or owner. Press Enter to search."
        loading={loading}
        error={loadError}
        onRetry={policies.refetch}
        hasMore={false}
        loadingMore={false}
        onLoadMore={() => undefined}
        isDisabled={busy}
        emptyText={hasAnyActivePolicy
          ? "All active policies are already linked to this control."
          : "No policies yet. Create a policy in Policies first."}
        noMatchText="No policies match this search."
      />
      <FormDrawerFooterContent>
        <SelectionTray items={trayItems} count={selectedIds.length} isDisabled={busy} />
      </FormDrawerFooterContent>
    </FormDrawer>
  );
}
