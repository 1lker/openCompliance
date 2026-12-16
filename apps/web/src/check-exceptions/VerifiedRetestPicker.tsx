import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { loadCheckTasksInScope, type RemediationTask as ConnectorRemediationTask } from "../connector-remediation/transport";
import { MemberPerson } from "../people/useMemberPeople";
import { isProgramRecordId } from "../program-scope/transport";
import { findRemediationForCheck } from "../remediation/transport";
import { isAuthError, type ApiError } from "../shared/apiError";
import { Facts, MachineText, PageFailure, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckTimestamp } from "../WorkspaceOverview";
import type { RetestCandidate } from "./transport";

type Lookup =
  | { kind: "loading" | "absent" | "unavailable" }
  | { kind: "incomplete"; before: string }
  | { kind: "error"; before?: string }
  | { kind: "ready"; candidate: RetestCandidate };

function candidateFromConnectorTask(task: ConnectorRemediationTask, checkId: string): RetestCandidate | "invalid" | null {
  if (task.status !== "verified" || task.closedBy !== "run" || !task.proofCheckId || !task.proofCheckedAt) {
    return null;
  }
  const matchesCheck = (task.checkId ?? task.sourceId) === checkId;
  if (!matchesCheck) return null;
  if (!isProgramRecordId(task.id)
    || task.proofCheckId === checkId
    || (task.proofRunId != null && !isProgramRecordId(task.proofRunId))
    || (task.verifiedBy != null && !isValidMemberId(task.verifiedBy.id))) {
    return "invalid";
  }
  return {
    id: task.id,
    proof: {
      ...(task.proofRunId ? { runId: task.proofRunId } : {}),
      checkId: task.proofCheckId,
      observedAt: task.proofCheckedAt,
      verifiedAt: task.verifiedAt ?? task.proofCheckedAt,
      ...(task.verifiedBy ? { verifiedBy: task.verifiedBy.id, verifiedByPerson: task.verifiedBy } : {}),
    },
  };
}

export default function VerifiedRetestPicker({ access, checkId, busy, error, onAccessError, onLink, onCancel }: {
  access: WorkspaceAccess;
  checkId: string;
  busy: boolean;
  error: string;
  onAccessError: (error?: ApiError) => void;
  onLink: (candidate: RetestCandidate) => void;
  onCancel: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const [state, setState] = useState<Lookup>({ kind: "loading" });
  const lifetime = useRef<AbortController | null>(null);
  const pending = useRef(false);
  const { workspaceId, memberId, role } = access;

  const load = useCallback(async (before?: string) => {
    const signal = lifetime.current?.signal;
    if (role !== "operator" || !signal || signal.aborted || pending.current) return;
    pending.current = true;
    setState({ kind: "loading" });
    try {
      if (before === undefined) {
        try {
          const unified = await loadCheckTasksInScope(checkId, workspaceId, memberId, signal);
          if (signal.aborted) return;
          if (unified.status === "scope_mismatch") {
            setState({ kind: "unavailable" });
            onAccessError();
            return;
          }
          for (const task of unified.tasks) {
            const matched = candidateFromConnectorTask(task, checkId);
            if (matched === "invalid") {
              setState({ kind: "unavailable" });
              onAccessError();
              return;
            }
            if (matched) {
              setState({ kind: "ready", candidate: matched });
              return;
            }
          }
          setState({ kind: "absent" });
          return;
        } catch (unifiedFailure) {
          if (signal.aborted) return;
          if (isAuthError(unifiedFailure)) {
            setState({ kind: "unavailable" });
            onAccessError(unifiedFailure);
            return;
          }
          // Fall back to the legacy GitHub remediation route when /api/remediations is unavailable.
        }
      }
      const result = await findRemediationForCheck(checkId, workspaceId, memberId, signal, { startBefore: before });
      if (signal.aborted) return;
      if (result.status === "scope_mismatch") {
        setState({ kind: "unavailable" });
        onAccessError();
      } else if (result.status === "incomplete") {
        setState({ kind: "incomplete", before: result.nextBefore });
      } else if (result.status === "found" && result.task.proof) {
        const { id, proof, failureCheckId } = result.task;
        if (!isProgramRecordId(id) || !isProgramRecordId(proof.runId) || !isValidMemberId(proof.verifiedBy)
          || failureCheckId !== checkId || proof.checkId === checkId) {
          setState({ kind: "unavailable" });
          onAccessError();
          return;
        }
        setState({ kind: "ready", candidate: { id, proof } });
      } else {
        setState({ kind: result.status === "unavailable" ? "unavailable" : "absent" });
      }
    } catch (failure) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        setState({ kind: "unavailable" });
        onAccessError(failure);
      } else {
        setState({ kind: "error", before });
      }
    } finally {
      if (!signal.aborted) pending.current = false;
    }
  }, [checkId, workspaceId, memberId, role, onAccessError]);

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    pending.current = false;
    void load();
    return () => controller.abort();
  }, [load]);

  return (
    <FormDrawer
      title={t("exceptions.chooseRetest")}
      size="wide"
      submitLabel={t("exceptions.linkRetest")}
      isSubmitting={busy}
      isSubmitDisabled={state.kind !== "ready"}
      isDirty={false}
      error={error}
      onSubmit={() => { if (!busy && state.kind === "ready") onLink(state.candidate); }}
      onClose={onCancel}
    >
      {state.kind === "loading" && <RegionSkeleton label={t("exceptions.findingRetest")} rows={2} />}
      {state.kind === "unavailable" && <Text as="p" color="secondary">{t("exceptions.unavailable")}</Text>}
      {state.kind === "absent" && <Text as="p" color="secondary">{t("exceptions.noRetest")}</Text>}
      {state.kind === "incomplete" && (
        <Banner status="info" title={t("exceptions.incomplete")}
          endContent={<Button type="button" label={t("exceptions.searchOlder")} variant="secondary"
            isDisabled={busy} onClick={() => void load(state.before)} />} />
      )}
      {state.kind === "error" && (
        <PageFailure
          kind="load"
          title={t("exceptions.searchFailed")}
          action={(
            <Button type="button" label={t("exceptions.retry")} variant="secondary"
              isDisabled={busy} onClick={() => void load(state.before)} />
          )}
        />
      )}
      {state.kind === "ready" && (
        <Facts placement="peek">
          <MetadataListItem label={t("exceptions.remediation")}><MachineText>{state.candidate.id}</MachineText></MetadataListItem>
          <MetadataListItem label={t("exceptions.proofCheck")}><MachineText>{state.candidate.proof.checkId}</MachineText></MetadataListItem>
          {state.candidate.proof.runId && (
            <MetadataListItem label={t("exceptions.scheduledRun")}><MachineText>{state.candidate.proof.runId}</MachineText></MetadataListItem>
          )}
          <MetadataListItem label={t("exceptions.observed")}><CheckTimestamp value={state.candidate.proof.observedAt} /></MetadataListItem>
          <MetadataListItem label={t("exceptions.verifiedBy")}>
            <TightStack>
              {state.candidate.proof.verifiedBy
                ? <MemberPerson person={state.candidate.proof.verifiedByPerson} inline />
                : <Text>{t("exceptions.passingRun")}</Text>}
              <Text type="supporting" color="secondary"><CheckTimestamp value={state.candidate.proof.verifiedAt} /></Text>
            </TightStack>
          </MetadataListItem>
        </Facts>
      )}
    </FormDrawer>
  );
}
