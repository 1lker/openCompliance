import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { clearToasts } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { Actions, Facts, InlineFacts, Rows, TightStack } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { DispositionText } from "../ui/status/DispositionText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import {
  isPolicyAccessDeniedError,
  pinnedPolicyLabel,
  type TargetDispositionSummary,
  type TargetFollowUpSummary,
} from "./helpers";
import { fetchEngagementPolicy } from "./transport";
import type { PolicyFeedbackTarget, SelectedPolicy, SelectedPolicyDetail } from "./types";

type LoadState =
  | { status: "idle" }
  | { status: "loading"; key: string }
  | { status: "ready"; key: string; policy: SelectedPolicyDetail }
  | { status: "denied"; key: string }
  | { status: "missing"; key: string }
  | { status: "error"; key: string; message: string };

/**
 * Read-only side peek (`InfoDrawer`, DESIGN.md §1.6) inspecting a policy version pinned to an
 * audit engagement. Reviewer disposition & follow-up forms open as a sibling `FormDrawer` owned by
 * `EngagementDetailSheet`, never nested inside this drawer.
 */
export default function PolicyInspectDrawer({
  access,
  engagementId,
  target,
  summary,
  isOpen,
  canReview,
  canRespond,
  disposition,
  followUps,
  onClose,
  onRecordDisposition,
  onOpenFollowUpDrawer,
  onViewFollowUpThread,
  onEngagementMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  target: { policyId: string; revision: number } | null;
  summary?: SelectedPolicy;
  isOpen: boolean;
  canReview: boolean;
  canRespond: boolean;
  disposition?: TargetDispositionSummary;
  followUps: readonly TargetFollowUpSummary[];
  onClose: () => void;
  onRecordDisposition: (target: PolicyFeedbackTarget, label: string) => void;
  onOpenFollowUpDrawer: (target: PolicyFeedbackTarget, label: string) => void;
  onViewFollowUpThread: (followUpId: string) => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [load, setLoad] = useState<LoadState>({ status: "idle" });
  const [attempt, setAttempt] = useState(0);
  const accessRef = useRef(access);
  accessRef.current = access;
  const onAuthFailureRef = useRef(onAuthFailure);
  onAuthFailureRef.current = onAuthFailure;
  const onEngagementMissingRef = useRef(onEngagementMissing);
  onEngagementMissingRef.current = onEngagementMissing;
  const settledRef = useRef<{ key: string; attempt: number } | null>(null);

  const policyId = target?.policyId ?? null;
  const targetRevision = target?.revision ?? null;
  const requestKey = policyId !== null && targetRevision !== null
    ? `${access.workspaceId}:${access.memberId}:${access.role}:${engagementId}:${policyId}:${targetRevision}`
    : null;

  useEffect(() => {
    if (requestKey) clearToasts();
  }, [requestKey]);

  useEffect(() => {
    if (policyId === null || targetRevision === null || !requestKey) {
      settledRef.current = null;
      setLoad({ status: "idle" });
      return;
    }
    if (!isOpen) return;
    if (settledRef.current?.key === requestKey && settledRef.current.attempt === attempt) return;

    const controller = new AbortController();
    setLoad((current) =>
      current.status === "ready" && current.key === requestKey
        ? current
        : { status: "loading", key: requestKey },
    );

    void fetchEngagementPolicy(
      accessRef.current,
      engagementId,
      policyId,
      targetRevision,
      withRequestTimeout(controller.signal),
    ).then(
      (response) => {
        if (controller.signal.aborted) return;
        settledRef.current = { key: requestKey, attempt };
        setLoad({ status: "ready", key: requestKey, policy: response.policy });
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isPolicyAccessDeniedError(failure)) {
          settledRef.current = { key: requestKey, attempt };
          setLoad({ status: "denied", key: requestKey });
          return;
        }
        if (failure instanceof ControlScopeError) {
          onAuthFailureRef.current();
          return;
        }
        if (isAuthError(failure)) {
          onAuthFailureRef.current(failure);
          return;
        }
        if (isNotFoundError(failure)) {
          settledRef.current = { key: requestKey, attempt };
          setLoad({ status: "missing", key: requestKey });
          onEngagementMissingRef.current();
          return;
        }
        settledRef.current = null;
        setLoad({
          status: "error",
          key: requestKey,
          message: "Could not load this pinned policy version.",
        });
      },
    );

    return () => controller.abort();
  }, [attempt, engagementId, isOpen, policyId, requestKey, targetRevision]);

  const policy = load.status === "ready" && load.key === requestKey ? load.policy : undefined;
  const title = policy?.title ?? summary?.title ?? "Pinned policy version";
  const revision = policy?.revision ?? target?.revision ?? summary?.revision;
  const subtitle = revision !== undefined ? `Version ${revision} · Pinned policy` : "Pinned policy";
  const feedbackTarget: PolicyFeedbackTarget | undefined = policy
    ? { kind: "policy_version", policyId: policy.policyId, revision: policy.revision }
    : undefined;
  const feedbackLabel = policy ? pinnedPolicyLabel(policy) : title;
  const footer = canReview && feedbackTarget ? (
    <Actions align="end" stretchBelow="narrow">
      <Button
        label="Open follow-up"
        variant="secondary"
        onClick={() => onOpenFollowUpDrawer(feedbackTarget, feedbackLabel)}
      />
      <Button
        label="Record disposition"
        variant="primary"
        onClick={() => onRecordDisposition(feedbackTarget, feedbackLabel)}
      />
    </Actions>
  ) : undefined;

  return (
    <InfoDrawer
      title={title}
      subtitle={subtitle}
      isOpen={isOpen && Boolean(target)}
      onClose={onClose}
      wholeTimes
      footer={footer}
    >
      {(!requestKey || load.status === "idle" || (load.status === "loading" && load.key === requestKey)) && (
        <PeekSkeleton label="Loading pinned policy version" />
      )}

      {load.status === "denied" && load.key === requestKey && (
        <EmptyState
          isCompact
          headingLevel={3}
          title="Policy revision not selected"
          description="This policy revision is not included in this engagement, so its text and approval record are not available."
        />
      )}

      {load.status === "missing" && load.key === requestKey && (
        <EmptyState
          isCompact
          headingLevel={3}
          title="Policy revision unavailable"
          description="This pinned policy revision could not be found in your current scope."
        />
      )}

      {load.status === "error" && load.key === requestKey && (
        <Banner
          status="error"
          role="alert"
          title={load.message}
          endContent={
            <Button
              label="Retry"
              variant="secondary"
              onClick={() => setAttempt((value) => value + 1)}
            />
          }
        />
      )}

      {policy && (
        <>
          <PeekBlock title="Version details">
            <Facts placement="stack" aria-label="Pinned policy details">
              <MetadataListItem label="In force">
                <Text hasTabularNumbers>
                  <DateText value={policy.effectiveFrom} />
                  {" – "}
                  {policy.supersededOn ? <DateText value={policy.supersededOn} /> : "Current"}
                </Text>
              </MetadataListItem>
              <MetadataListItem label="Revision fingerprint">
                <Identifier value={policy.revisionDigest} label="policy revision fingerprint" />
              </MetadataListItem>
              <MetadataListItem label="Approved by">
                <TightStack>
                  <Person
                    person={policy.approval.reviewedBy}
                    secondary={<DateText value={policy.approval.reviewedAt} withTime />}
                    inline
                  />
                  {policy.approval.reason && (
                    <WrittenText color="secondary">{policy.approval.reason}</WrittenText>
                  )}
                  {policy.approval.singleOperator && (
                    <Text color="secondary">
                      Single-operator approval (author approved their own revision)
                    </Text>
                  )}
                  {!policy.approval.approvalRecorded && (
                    <Text color="secondary">
                      Published before approval records were captured
                    </Text>
                  )}
                </TightStack>
              </MetadataListItem>
              <MetadataListItem label="Selection">
                <Text>{policy.frozen ? "Frozen at selection" : "Pinned to engagement window"}</Text>
              </MetadataListItem>
            </Facts>
          </PeekBlock>

          <PeekBlock title="Reviewer feedback">
            <TightStack>
              {disposition ? (
                <>
                  <DispositionText
                    disposition={disposition.disposition}
                    reviewer={disposition.reviewerName}
                  />
                  <Text type="supporting" color="secondary">
                    Recorded <DateText value={disposition.recordedAt} withTime />
                  </Text>
                  {disposition.rationale && (
                    <WrittenText color="secondary">{disposition.rationale}</WrittenText>
                  )}
                </>
              ) : (
                <DispositionText disposition="pending_review" />
              )}
            </TightStack>

            {followUps.length > 0 && (
              <Rows kind="log" aria-label="Policy follow-ups">
                {followUps.map((item) => (
                  <ListItem
                    key={item.id}
                    align="start"
                    label={
                      <LifecycleText
                        kind="follow_up"
                        state={item.resolved ? "resolved" : "open"}
                      />
                    }
                    description={
                      <TightStack>
                        <InlineFacts
                          items={[
                            item.authorName ?? undefined,
                            <DateText value={item.recordedAt} withTime />,
                            item.replyCount > 0
                              ? (item.replyCount === 1 ? "1 reply" : `${item.replyCount} replies`)
                              : undefined,
                          ]}
                        />
                        {item.prompt && <WrittenText>{item.prompt}</WrittenText>}
                      </TightStack>
                    }
                    endContent={
                      <Button
                        label={canRespond && !item.resolved ? "Respond" : "Open thread"}
                        variant="ghost"
                        onClick={() => onViewFollowUpThread(item.id)}
                      />
                    }
                  />
                ))}
              </Rows>
            )}
          </PeekBlock>

          <PeekBlock title="Approved policy text">
            <WrittenText>{policy.content}</WrittenText>
          </PeekBlock>
        </>
      )}
    </InfoDrawer>
  );
}
