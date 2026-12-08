import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { withRequestTimeout } from "../requestTimeout";
import { DateText } from "../ui/DateText";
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
  isAuthError,
  isNotFoundError,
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
  const requestKey = target
    ? `${access.workspaceId}:${access.memberId}:${access.role}:${engagementId}:${target.policyId}:${target.revision}`
    : null;

  useEffect(() => {
    if (!target || !requestKey) {
      setLoad({ status: "idle" });
      return;
    }
    if (!isOpen) return;

    const controller = new AbortController();
    setLoad((current) =>
      current.status === "ready" && current.key === requestKey
        ? current
        : { status: "loading", key: requestKey },
    );

    void fetchEngagementPolicy(
      access,
      engagementId,
      target.policyId,
      target.revision,
      withRequestTimeout(controller.signal),
    ).then(
      (response) => {
        if (controller.signal.aborted) return;
        setLoad({ status: "ready", key: requestKey, policy: response.policy });
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isPolicyAccessDeniedError(failure)) {
          setLoad({ status: "denied", key: requestKey });
          return;
        }
        if (failure instanceof ControlScopeError) {
          onAuthFailure();
          return;
        }
        if (isAuthError(failure)) {
          onAuthFailure(failure);
          return;
        }
        if (isNotFoundError(failure)) {
          setLoad({ status: "missing", key: requestKey });
          onEngagementMissing();
          return;
        }
        setLoad({
          status: "error",
          key: requestKey,
          message: "Could not load this pinned policy version.",
        });
      },
    );

    return () => controller.abort();
  }, [access, attempt, engagementId, isOpen, onAuthFailure, onEngagementMissing, requestKey, target]);

  const policy = load.status === "ready" && load.key === requestKey ? load.policy : undefined;
  const title = policy?.title ?? summary?.title ?? "Pinned policy version";
  const revision = policy?.revision ?? target?.revision ?? summary?.revision;
  const subtitle = revision !== undefined ? `Version ${revision} · Pinned policy` : "Pinned policy";
  const feedbackTarget: PolicyFeedbackTarget | undefined = policy
    ? { kind: "policy_version", policyId: policy.policyId, revision: policy.revision }
    : undefined;
  const feedbackLabel = policy ? pinnedPolicyLabel(policy) : title;

  return (
    <InfoDrawer
      title={title}
      subtitle={subtitle}
      isOpen={isOpen && Boolean(target)}
      onClose={onClose}
      wholeTimes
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
              <MetadataListItem label="Version">
                <Text hasTabularNumbers>Version {policy.revision}</Text>
              </MetadataListItem>
              <MetadataListItem label="Effective from">
                <DateText value={policy.effectiveFrom} />
              </MetadataListItem>
              <MetadataListItem label="Superseded on">
                {policy.supersededOn
                  ? <DateText value={policy.supersededOn} />
                  : <Text color="secondary">Current</Text>}
              </MetadataListItem>
              <MetadataListItem label="Digest">
                <Identifier value={policy.revisionDigest} label="policy revision digest" />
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
                    <Text type="supporting" color="secondary">
                      Single-operator approval (author approved their own revision)
                    </Text>
                  )}
                  {!policy.approval.approvalRecorded && (
                    <Text type="supporting" color="secondary">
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

          <PeekBlock title="Approved policy text">
            <WrittenText>{policy.content}</WrittenText>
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

            {canReview && feedbackTarget && (
              <Actions stretchBelow="narrow">
                <Button
                  label="Record disposition"
                  variant="secondary"
                  onClick={() => onRecordDisposition(feedbackTarget, feedbackLabel)}
                />
                <Button
                  label="Open follow-up"
                  variant="secondary"
                  onClick={() => onOpenFollowUpDrawer(feedbackTarget, feedbackLabel)}
                />
              </Actions>
            )}
          </PeekBlock>
        </>
      )}
    </InfoDrawer>
  );
}
