import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ScopePageActions, ScopeRecordTime } from "../program-scope/ScopeRecords";
import { bounded, useScopeRecords } from "../program-scope/useScopeRecords";
import type { ScopePage } from "../program-scope/transport";
import ControlEvidenceSubmission from "./ControlEvidenceSubmission";
import EvidenceRequestForm from "./EvidenceRequestForm";
import { createEvidenceRequest, listEvidenceRequests, submitEvidenceRequest, type EvidenceChoice, type EvidenceRequest,
  type RequestDraft } from "./evidenceRequestTransport";
import ManualEvidenceDetails from "./ManualEvidenceDetails";
import { ControlApiError, ControlScopeError, type Control } from "./transport";

type Action = { kind: "create" } | { kind: "submit"; id: string };

export default function ControlEvidenceRequests({ access, control, needsReload, onAccessError, onStaleControl, onReloadControl }: {
  access: WorkspaceAccess;
  control: Control;
  needsReload: boolean;
  onAccessError: (failure: unknown) => boolean;
  onStaleControl: () => void;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
}) {
  const [action, setAction] = useState<Action>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [stalePage, setStalePage] = useState<ScopePage<EvidenceRequest>>();
  const mutation = useRef<AbortController | null>(null);
  const requestKey = useRef<{ key: string; id: string } | undefined>(undefined);
  const heading = useRef<HTMLHeadingElement>(null);
  const createButton = useRef<HTMLButtonElement>(null);
  const reloadButton = useRef<HTMLButtonElement>(null);
  const submitButtons = useRef(new Map<string, HTMLButtonElement>());
  const previousAction = useRef<Action | undefined>(undefined);

  const rejectScope = useCallback((failure: unknown) => {
    mutation.current?.abort();
    mutation.current = null;
    setBusy(false);
    setNotice("");
    setAction(undefined);
    onAccessError(failure);
  }, [onAccessError]);
  const read = useCallback((before: string | null, signal: AbortSignal) =>
    listEvidenceRequests(access, control.id, before, signal), [access, control.id]);
  const records = useScopeRecords(read, rejectScope);
  const requiresRefresh = stalePage !== undefined && stalePage === records.page;
  const canAct = records.page !== undefined && records.status !== "loading" && !requiresRefresh;
  const cursor = records.page?.nextBefore ?? null;

  useLayoutEffect(() => () => mutation.current?.abort(), []);
  useLayoutEffect(() => {
    if (!action && previousAction.current) {
      const prior = previousAction.current;
      const target = prior.kind === "create" ? (needsReload ? reloadButton.current : createButton.current)
        : submitButtons.current.get(prior.id);
      (target && !target.disabled ? target : heading.current)?.focus();
    }
    previousAction.current = action;
  }, [action, needsReload]);

  function open(next: Action) {
    if (!canAct || mutation.current || action) return;
    setError("");
    setNotice("");
    setAction(next);
  }

  function close() {
    if (mutation.current) return;
    setError("");
    setAction(undefined);
  }

  function refreshRequests(message: string) {
    setAction(undefined);
    setNotice(message);
    setStalePage(records.page);
    void records.load();
  }

  async function run(operation: (signal: AbortSignal) => Promise<void>, onFailure: (failure: unknown) => void) {
    if (mutation.current) return;
    const controller = new AbortController();
    mutation.current = controller;
    setBusy(true);
    setError("");
    try {
      await operation(bounded(controller.signal));
    } catch (failure) {
      if (!controller.signal.aborted) onFailure(failure);
    } finally {
      if (mutation.current === controller) mutation.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  function save(draft: RequestDraft | { request: EvidenceRequest; choice: EvidenceChoice }) {
    if (!canAct || mutation.current) return;
    const submitting = "request" in draft;
    if (submitting ? action?.kind !== "submit" || action.id !== draft.request.id || draft.request.status !== "open"
      || !draft.request.assigneeActive || draft.request.assigneeMemberId !== access.memberId : action?.kind !== "create" || needsReload) return;
    const key = submitting
      ? JSON.stringify({ id: draft.request.id, choice: draft.choice.kind === "existing" ? draft.choice.evidence.id : draft.choice })
      : JSON.stringify({ revision: control.revision, draft });
    if (requestKey.current?.key !== key) requestKey.current = { key, id: crypto.randomUUID() };
    const { id } = requestKey.current;
    void run(async (signal) => {
      const saved = submitting ? await submitEvidenceRequest(access, draft.request, draft.choice, id, signal)
        : await createEvidenceRequest(access, control, draft, id, signal);
      if (signal.aborted) return;
      requestKey.current = undefined;
      records.remember(saved);
      setAction(undefined);
      setNotice(submitting ? "Evidence submitted." : "Evidence request sent.");
    }, (failure) => {
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "evidence_request_assignee_required" || code === "evidence_request_already_submitted") {
        refreshRequests(code === "evidence_request_already_submitted" ? "Evidence is already submitted."
          : "Only the assigned operator can submit evidence.");
      } else if (failure instanceof ApiError && failure.status === 404) {
        refreshRequests(submitting ? "The evidence request or selected record is unavailable." : "The control or assignee is unavailable.");
      } else if (records.rejectScope(failure)) {
        return;
      } else if (!submitting && code === "revision_changed") {
        onStaleControl();
        setAction(undefined);
      } else if (!submitting && code === "invalid_due_date") {
        setError("Choose today or a later UTC date.");
      } else if (code === "request_id_reused") {
        requestKey.current = undefined;
        setError("This request conflicts with a saved operation. Review the details before retrying.");
      } else {
        setError(submitting ? "Could not submit evidence. Try again." : "Could not send the evidence request. Try again.");
      }
    });
  }

  return (
    <VStack as="section" id="control-evidence-requests" aria-labelledby="evidence-requests-heading" gap={3}>
      <HStack gap={2} wrap="wrap" justify="between" vAlign="center">
        <Heading level={3} id="evidence-requests-heading" ref={heading} tabIndex={-1}>Evidence requests</Heading>
        {!needsReload && action?.kind !== "create" && (
          <Button ref={createButton} label="Request evidence" variant="primary" isDisabled={!canAct || Boolean(action)}
            onClick={() => open({ kind: "create" })} />
        )}
      </HStack>
      {notice && <Text as="p" role="status">{notice}</Text>}
      {needsReload && (
        <Banner status="warning" role="alert" title="The control revision changed."
          description="Reload the current revision before requesting evidence."
          endContent={<Button ref={reloadButton} label="Reload control revision" variant="secondary" isLoading={busy}
            isDisabled={Boolean(action)} onClick={() => void run(async (signal) => { await onReloadControl(signal); }, (failure) => {
              if (!records.rejectScope(failure)) setNotice("Could not load the current control revision.");
            })} />} />
      )}
      {action?.kind === "create" && (
        <EvidenceRequestForm access={access} control={control} busy={busy} error={error}
          onCancel={close} onSend={save} onAuthFailure={(failure) => void records.rejectScope(failure ?? new ControlScopeError())} />
      )}
      {records.page?.items.length ? (
        <List hasDividers aria-label="Requests for this control" density="compact">
          {records.page.items.map((request) => {
            const canSubmit = request.status === "open" && request.assigneeActive && request.assigneeMemberId === access.memberId;
            return (
              <ListItem key={request.id} label={<Text id={`evidence-request-${request.id}`} weight="semibold"
                style={{ whiteSpace: "pre-wrap" }}>{request.prompt}</Text>}
                description={(
                  <VStack gap={2} hAlign="start">
                    <Text type="supporting">{request.controlTitle} · Revision {request.controlRevision}</Text>
                    <Text type="supporting">
                      {request.status === "submitted" ? "Submitted" : request.overdue ? "Open · Overdue" : "Open"}
                      {" · Due "}<time dateTime={request.dueOn}>{request.dueOn}</time> (UTC)
                    </Text>
                    <Text type="supporting">Assignee <Code>{request.assigneeMemberId}</Code>{request.assigneeActive ? "" : " (inactive)"}</Text>
                    <ScopeRecordTime label="Requested by" member={request.requestedByMemberId} timestamp={request.requestedAt} />
                    {request.submission ? (
                      <VStack gap={1}>
                        <ScopeRecordTime label="Submitted by" member={request.submission.submittedByMemberId} timestamp={request.submission.submittedAt} />
                        <Text type="supporting" weight="semibold">{request.submission.evidence.title}</Text>
                        <ManualEvidenceDetails evidence={request.submission.evidence} />
                      </VStack>
                    ) : canSubmit && (action?.kind === "submit" && action.id === request.id ? (
                      <ControlEvidenceSubmission access={access} request={request} busy={busy} error={error}
                        onCancel={close} onConfirm={(choice) => save({ request, choice })} onScopeError={rejectScope} />
                    ) : (
                      <Button label="Submit evidence" aria-describedby={`evidence-request-${request.id}`}
                        ref={(element) => { if (element) submitButtons.current.set(request.id, element); else submitButtons.current.delete(request.id); }}
                        isDisabled={!canAct || Boolean(action)} onClick={() => open({ kind: "submit", id: request.id })} />
                    ))}
                  </VStack>
                )} />
            );
          })}
        </List>
      ) : records.page && <Text as="p" color="secondary">No evidence requests for this control.</Text>}
      <ScopePageActions label="evidence requests" status={records.status} hasOlder={!requiresRefresh && cursor !== null}
        disabled={Boolean(action) || busy} load={() => void records.load(requiresRefresh ? null : cursor)} />
    </VStack>
  );
}
