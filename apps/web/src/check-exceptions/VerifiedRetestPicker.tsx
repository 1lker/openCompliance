import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useId, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { MemberPerson } from "../people/useMemberPeople";
import { isProgramRecordId } from "../program-scope/transport";
import { findRemediationForCheck } from "../remediation/transport";
import { CheckTimestamp } from "../WorkspaceOverview";
import type { RetestCandidate } from "./transport";

type Lookup =
  | { kind: "loading" | "absent" | "unavailable" }
  | { kind: "incomplete"; before: string }
  | { kind: "error"; before?: string }
  | { kind: "ready"; candidate: RetestCandidate };

export default function VerifiedRetestPicker({ access, checkId, busy, error, onAccessError, onLink, onCancel }: {
  access: WorkspaceAccess;
  checkId: string;
  busy: boolean;
  error: string;
  onAccessError: (error?: ApiError) => void;
  onLink: (candidate: RetestCandidate) => void;
  onCancel: () => void;
}) {
  const [state, setState] = useState<Lookup>({ kind: "loading" });
  const lifetime = useRef<AbortController | null>(null);
  const pending = useRef(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const headingId = useId();
  const narrow = useIsNarrow();
  const { workspaceId, memberId, role } = access;

  const load = useCallback(async (before?: string) => {
    const signal = lifetime.current?.signal;
    if (role !== "operator" || !signal || signal.aborted || pending.current) return;
    pending.current = true;
    setState({ kind: "loading" });
    try {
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
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        setState({ kind: "unavailable" });
        onAccessError(failure);
      } else {
        setState({ kind: "error", before });
      }
    } finally {
      if (!signal.aborted) pending.current = false;
    }
  }, [checkId, workspaceId, memberId, role, onAccessError]);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    pending.current = false;
    heading.current?.focus();
    void load();
    return () => controller.abort();
  }, [load]);

  return (
    <VStack as="section" aria-labelledby={headingId} gap={3}>
      <Divider />
      <Heading id={headingId} level={3} accessibilityLevel={4} ref={heading} tabIndex={-1}>Choose verified retest</Heading>
      {state.kind === "loading" && <Spinner label="Finding verified retest" />}
      {state.kind === "unavailable" && <Text as="p" type="supporting">Verified retest lookup is unavailable.</Text>}
      {state.kind === "absent" && <Text as="p" type="supporting">No verified scheduled retest was found for this check.</Text>}
      {state.kind === "incomplete" && (
        <Banner status="info" title="Remediation lookup incomplete"
          endContent={<Button label="Search older remediations" variant="secondary" className="exception-action exception-banner-action"
            isDisabled={busy} onClick={() => void load(state.before)} />} />
      )}
      {state.kind === "error" && (
        <Banner status="error" role="alert" title="Could not find the verified retest"
          endContent={<Button label="Retry" variant="secondary" className="exception-action"
            isDisabled={busy} onClick={() => void load(state.before)} />} />
      )}
      {state.kind === "ready" && (
        <MetadataList label={{ position: "top" }} orientation={narrow ? "vertical" : "horizontal"}>
          <MetadataListItem label="Remediation"><Code>{state.candidate.id}</Code></MetadataListItem>
          <MetadataListItem label="Proof check"><Code>{state.candidate.proof.checkId}</Code></MetadataListItem>
          <MetadataListItem label="Scheduled run"><Code>{state.candidate.proof.runId}</Code></MetadataListItem>
          <MetadataListItem label="Observed"><CheckTimestamp value={state.candidate.proof.observedAt} /></MetadataListItem>
          <MetadataListItem label="Verified by">
            <VStack gap={0.5}>
              <MemberPerson person={state.candidate.proof.verifiedByPerson} inline />
              <Text type="supporting" color="secondary"><CheckTimestamp value={state.candidate.proof.verifiedAt} /></Text>
            </VStack>
          </MetadataListItem>
        </MetadataList>
      )}
      {error && <Banner status="error" role="alert" title={error} />}
      {narrow ? (
        <VStack gap={2}>
          <Button label="Link verified retest" variant="primary" width="100%" className="exception-action"
            isLoading={busy} isDisabled={busy || state.kind !== "ready"}
            onClick={() => { if (!busy && state.kind === "ready") onLink(state.candidate); }} />
          <Button label="Cancel" width="100%" className="exception-action" variant="ghost" isDisabled={busy} onClick={onCancel} />
        </VStack>
      ) : (
        <HStack gap={2} wrap="wrap">
          <Button label="Link verified retest" variant="primary" className="exception-action"
            isLoading={busy} isDisabled={busy || state.kind !== "ready"}
            onClick={() => { if (!busy && state.kind === "ready") onLink(state.candidate); }} />
          <Button label="Cancel" className="exception-action" variant="ghost" isDisabled={busy} onClick={onCancel} />
        </HStack>
      )}
    </VStack>
  );
}
