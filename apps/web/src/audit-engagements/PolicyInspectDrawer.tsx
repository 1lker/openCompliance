import { translate, inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { formatDateTime } from "../ui/format";
import { clearToasts } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { Facts, InlineFacts, ListRow, PageFailure, Rows, TightStack } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { DispositionText } from "../ui/status/DispositionText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { MarkdownText } from "../ui/forms/MarkdownEditorPreview";
import { withoutTitleHeading } from "../ui/forms/markdownSource";
import { WrittenText } from "../ui/WrittenText";
import {
  isPolicyAccessDeniedError,
  pinnedPolicyLabel,
  type TargetDispositionSummary,
  type TargetFollowUpSummary,
} from "./helpers";
import { PolicyLanguageSwitch, usePolicyTextLanguage } from "../policies/PolicyTextLanguage";
import { textIn } from "../policies/secondText";
import { fetchEngagementPolicy } from "./transport";
import type { PolicyFeedbackTarget, SelectedPolicy, SelectedPolicyDetail } from "./types";
import { PeekNotFound } from "../ui/states";
import { AuditedExceptions } from "./AuditedExceptions";

/** The pictures of a policy whose text shows none. */
const NO_PICTURES: NonNullable<SelectedPolicyDetail["pictures"]> = [];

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
  const { t: auditT } = useTranslation("audit-engagements");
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
          message: translate("couldNotLoadThisPinnedPolicyVersion"),
        });
      },
    );

    return () => controller.abort();
  }, [attempt, engagementId, isOpen, policyId, requestKey, targetRevision]);

  const policy = load.status === "ready" && load.key === requestKey ? load.policy : undefined;
  const { language, setLanguage } = usePolicyTextLanguage(policy?.secondText);
  const text = policy && textIn(policy, language);
  const title = policy?.title ?? summary?.title ?? auditT("pinnedPolicyVersion");
  const revision = policy?.revision ?? target?.revision ?? summary?.revision;
  const subtitle = revision !== undefined ? auditT("versionRevisionPinnedPolicy", { revision: inlineCount(revision) }) : auditT("pinnedPolicy");
  const feedbackTarget: PolicyFeedbackTarget | undefined = policy
    ? { kind: "policy_version", policyId: policy.policyId, revision: policy.revision }
    : undefined;
  const feedbackLabel = policy ? pinnedPolicyLabel(policy) : title;
  const footer = canReview && feedbackTarget ? (
    <>
      <Button
        label={auditT("openFollowUp")}
        variant="secondary"
        onClick={() => onOpenFollowUpDrawer(feedbackTarget, feedbackLabel)}
      />
      <Button
        label={auditT("recordDisposition")}
        variant="primary"
        onClick={() => onRecordDisposition(feedbackTarget, feedbackLabel)}
      />
    </>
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
        <PeekSkeleton label={auditT("loadingPinnedPolicyVersion")} />
      )}

      {load.status === "denied" && load.key === requestKey && (
        <EmptyState
          isCompact
          headingLevel={3}
          title={auditT("policyRevisionNotSelected")}
          description={auditT("thisPolicyRevisionIsNotIncludedInThisEngagement")}
        />
      )}

      {load.status === "missing" && load.key === requestKey && (
        <PeekNotFound title={auditT("policyRevisionUnavailable")} description={auditT("thisPinnedPolicyRevisionCouldNotBeFoundIn")} />
      )}

      {load.status === "error" && load.key === requestKey && (
        <PageFailure
          kind="load"
          title={load.message}
          onRetry={() => setAttempt((value) => value + 1)}
        />
      )}

      {policy && (
        <>
          <PeekBlock title={auditT("versionDetails")}>
            <Facts placement="stack" aria-label={auditT("pinnedPolicyDetails")}>
              <MetadataListItem label={auditT("inForce")}>
                <Text hasTabularNumbers>
                  <DateText value={policy.effectiveFrom} />
                  {" – "}
                  {policy.supersededOn ? <DateText value={policy.supersededOn} /> : auditT("current")}
                </Text>
              </MetadataListItem>
              <MetadataListItem label={auditT("revisionFingerprint")}>
                <Identifier value={policy.revisionDigest} label={auditT("policyRevisionFingerprint")} />
              </MetadataListItem>
              <MetadataListItem label={auditT("approvedBy")}>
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
                    <Text color="secondary">{auditT("singleOperatorApprovalAuthorApprovedTheirOwnRevision")}</Text>
                  )}
                  {!policy.approval.approvalRecorded && (
                    <Text color="secondary">{auditT("publishedBeforeApprovalRecordsWereCaptured")}</Text>
                  )}
                </TightStack>
              </MetadataListItem>
              <MetadataListItem label={auditT("selection")}>
                <Text>{policy.frozen ? auditT("frozenAtSelection") : auditT("pinnedToEngagementWindow")}</Text>
              </MetadataListItem>
            </Facts>
          </PeekBlock>

          <PeekBlock title={auditT("policyExceptions.title")}>
            <AuditedExceptions exceptions={policy.exceptions} />
          </PeekBlock>

          <PeekBlock title={auditT("reviewerFeedback")}>
            <TightStack>
              {disposition ? (
                <>
                  <DispositionText
                    disposition={disposition.disposition}
                    reviewer={disposition.reviewerName}
                  />
                  <Text type="supporting" color="secondary">{auditT("recorded")} <DateText value={disposition.recordedAt} withTime />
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
              <Rows kind="log" aria-label={auditT("policyFollowUps")}>
                {followUps.map((item) => {
                  const replies = item.replyCount > 0
                    ? (translate("counts.reply", { count: item.replyCount, value: inlineCount(item.replyCount) }))
                    : undefined;
                  const metaTitle = [item.authorName, formatDateTime(item.recordedAt), replies].filter(Boolean).join(" · ");
                  return (
                    <ListRow
                      key={item.id}
                      title={(
                        <LifecycleText
                          kind="follow_up"
                          state={item.resolved ? "resolved" : "open"}
                        />
                      )}
                      meta={(
                        <InlineFacts
                          items={[
                            item.authorName ?? undefined,
                            <DateText value={item.recordedAt} withTime />,
                            replies,
                          ]}
                        />
                      )}
                      metaTitle={metaTitle}
                      body={item.prompt ? <WrittenText>{item.prompt}</WrittenText> : undefined}
                      onActivate={() => onViewFollowUpThread(item.id)}
                      activateHint={canRespond && !item.resolved ? auditT("respond") : auditT("openThread")}
                    />
                  );
                })}
              </Rows>
            )}
          </PeekBlock>

          <PeekBlock title={auditT("approvedPolicyText")}>
            {policy.secondText && <PolicyLanguageSwitch second={policy.secondText} value={language} onChange={setLanguage} />}
            {text && text.title !== policy.title && <Text weight="semibold">{text.title}</Text>}
            {text && <MarkdownText text={withoutTitleHeading(text.content, text.title)} pictures={policy.pictures ?? NO_PICTURES} />}
          </PeekBlock>
        </>
      )}
    </InfoDrawer>
  );
}
