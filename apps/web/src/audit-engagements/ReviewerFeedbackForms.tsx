import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { isAuthError, isNotFoundError, isValidFeedbackText } from "./helpers";
import { recordAuditEngagementFeedback } from "./transport";
import { EngagementApiError, type AuditSelection, type RecordedDisposition } from "./types";
import { useStableRequestId } from "./useStableRequestId";

export function ReviewerFeedbackForms({
  access,
  engagementId,
  selection,
  onCommitted,
  onEngagementMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  selection: AuditSelection;
  onCommitted: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [disposition, setDisposition] = useState<RecordedDisposition>("accepted");
  const [rationale, setRationale] = useState("");
  const [dispositionBusy, setDispositionBusy] = useState(false);
  const [dispositionError, setDispositionError] = useState("");
  const [dispositionRetired, setDispositionRetired] = useState(false);

  const [prompt, setPrompt] = useState("");
  const [followUpBusy, setFollowUpBusy] = useState(false);
  const [followUpError, setFollowUpError] = useState("");
  const [followUpRetired, setFollowUpRetired] = useState(false);

  const controllerRef = useRef<AbortController | null>(null);
  const dispositionPending = useRef(false);
  const followUpPending = useRef(false);

  useEffect(() => {
    setDispositionRetired(false);
    setFollowUpRetired(false);
    setDispositionError("");
    setFollowUpError("");
    const controller = new AbortController();
    controllerRef.current = controller;
    return () => controller.abort();
  }, [engagementId, selection]);

  const dispositionKey = useMemo(
    () =>
      JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        engagementId,
        action: "disposition",
        selection,
        disposition,
        rationale: rationale.trim(),
      }),
    [access.memberId, access.workspaceId, disposition, engagementId, rationale, selection],
  );
  const dispositionToken = useStableRequestId(dispositionKey);

  const followUpKey = useMemo(
    () =>
      JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        engagementId,
        action: "follow_up",
        selection,
        prompt: prompt.trim(),
      }),
    [access.memberId, access.workspaceId, engagementId, prompt, selection],
  );
  const followUpToken = useStableRequestId(followUpKey);

  async function submitDisposition(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted || dispositionPending.current || !isValidFeedbackText(rationale)) return;

    dispositionPending.current = true;
    setDispositionBusy(true);
    setDispositionError("");
    const requestId = dispositionToken.getRequestId("disp");

    try {
      await recordAuditEngagementFeedback(
        engagementId,
        {
          workspaceId: access.workspaceId,
          memberId: access.memberId,
          requestId,
          action: "disposition",
          selection,
          disposition,
          rationale: rationale.trim(),
        },
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      // Retire committed form immediately before awaiting GET refresh.
      dispositionToken.rotateRequestId();
      setRationale("");
      setDisposition("accepted");
      setDispositionRetired(true);
      onCommitted();
    } catch (error: unknown) {
      if (signal.aborted) return;
      if (isAuthError(error)) {
        onAuthFailure(error);
        return;
      }
      if (isNotFoundError(error)) {
        onEngagementMissing();
        return;
      }
      if (error instanceof EngagementApiError && error.code === "request_id_reused") {
        dispositionToken.rotateRequestId();
        setDispositionError("This request ID conflicted with a prior submission. Submit again to retry.");
      } else {
        setDispositionError("Could not record disposition. Try again.");
      }
    } finally {
      dispositionPending.current = false;
      if (!signal.aborted) setDispositionBusy(false);
    }
  }

  async function submitFollowUp(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted || followUpPending.current || !isValidFeedbackText(prompt)) return;

    followUpPending.current = true;
    setFollowUpBusy(true);
    setFollowUpError("");
    const requestId = followUpToken.getRequestId("fup");

    try {
      await recordAuditEngagementFeedback(
        engagementId,
        {
          workspaceId: access.workspaceId,
          memberId: access.memberId,
          requestId,
          action: "follow_up",
          selection,
          prompt: prompt.trim(),
        },
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      // Retire committed form immediately before awaiting GET refresh.
      followUpToken.rotateRequestId();
      setPrompt("");
      setFollowUpRetired(true);
      onCommitted();
    } catch (error: unknown) {
      if (signal.aborted) return;
      if (isAuthError(error)) {
        onAuthFailure(error);
        return;
      }
      if (isNotFoundError(error)) {
        onEngagementMissing();
        return;
      }
      if (error instanceof EngagementApiError && error.code === "request_id_reused") {
        followUpToken.rotateRequestId();
        setFollowUpError("This request ID conflicted with a prior submission. Submit again to retry.");
      } else {
        setFollowUpError("Could not open follow-up. Try again.");
      }
    } finally {
      followUpPending.current = false;
      if (!signal.aborted) setFollowUpBusy(false);
    }
  }

  return (
    <VStack gap={4} className="engagements-subpanel" aria-label="Reviewer feedback actions">
      {dispositionRetired ? (
        <VStack gap={2} role="status" className="engagements-form-section">
          <Heading level={5}>Disposition recorded</Heading>
          <Text as="p" color="secondary">Your disposition was saved to the engagement feedback ledger.</Text>
          <Button
            label="Record another disposition"
            variant="secondary"
            size="sm"
            className="engagements-touch-action"
            onClick={() => setDispositionRetired(false)}
          />
        </VStack>
      ) : (
        <form onSubmit={(event) => void submitDisposition(event)}>
          <VStack gap={3} className="engagements-form-section">
            <Heading level={5}>Record disposition</Heading>
            <RadioList
              label="Disposition"
              value={disposition}
              onChange={(value) => {
                if (value === "accepted" || value === "follow_up_requested" || value === "exception_noted") {
                  setDisposition(value);
                }
              }}
              isDisabled={dispositionBusy}
              isRequired
            >
              <RadioListItem label="Accepted" value="accepted" />
              <RadioListItem label="Follow-up requested" value="follow_up_requested" />
              <RadioListItem label="Exception noted" value="exception_noted" />
            </RadioList>
            <TextArea
              label="Disposition rationale"
              description="Up to 2,000 characters."
              value={rationale}
              onChange={setRationale}
              isRequired
              isDisabled={dispositionBusy}
              rows={3}
            />
            {dispositionError && <Banner status="error" role="alert" title={dispositionError} />}
            <Button
              type="submit"
              label="Record disposition"
              variant="primary"
              className="engagements-touch-action"
              isLoading={dispositionBusy}
              isDisabled={!isValidFeedbackText(rationale)}
            />
          </VStack>
        </form>
      )}

      <Divider />

      {followUpRetired ? (
        <VStack gap={2} role="status" className="engagements-form-section">
          <Heading level={5}>Follow-up opened</Heading>
          <Text as="p" color="secondary">Your follow-up question was posted to the engagement feedback ledger.</Text>
          <Button
            label="Open another follow-up"
            variant="secondary"
            size="sm"
            className="engagements-touch-action"
            onClick={() => setFollowUpRetired(false)}
          />
        </VStack>
      ) : (
        <form onSubmit={(event) => void submitFollowUp(event)}>
          <VStack gap={3} className="engagements-form-section">
            <Heading level={5}>Open follow-up question</Heading>
            <TextArea
              label="Follow-up prompt"
              description="Request clarification from the operator on this selected item."
              value={prompt}
              onChange={setPrompt}
              isRequired
              isDisabled={followUpBusy}
              rows={3}
            />
            {followUpError && <Banner status="error" role="alert" title={followUpError} />}
            <Button
              type="submit"
              label="Open follow-up"
              variant="secondary"
              className="engagements-touch-action"
              isLoading={followUpBusy}
              isDisabled={!isValidFeedbackText(prompt)}
            />
          </VStack>
        </form>
      )}
    </VStack>
  );
}
