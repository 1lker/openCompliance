import { translate, inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { clearToasts, useActionToast } from "../ui/feedback";
import { formatDate, formatDateTime } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import { Actions, Facts, InlineFacts, InlineRow, ItemLines, ListRow, MachineText, PageFailure, RegisterTable, Rows, TightStack } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { DispositionText } from "../ui/status/DispositionText";
import { DueText } from "../ui/status/DueText";
import { AuditLifecycleText } from "./AuditStatus";
import { truncateMiddle } from "../ui/truncate";
import { WrittenText } from "../ui/WrittenText";
import {
  isPolicyAccessDeniedError,
  pinnedPolicyRosterLabel,
  type TargetDispositionSummary,
  type TargetFollowUpSummary,
} from "./helpers";
import { exportEngagementPolicyRoster, fetchEngagementPolicyRoster } from "./transport";
import type {
  PolicyFeedbackTarget,
  PolicyRosterRow,
  SelectedPolicyRosterDetail,
  SelectedPolicyRosterSummary,
} from "./types";
import { policyLanguageName } from "../policies/secondText";
import { PeekNotFound } from "../ui/states";
import { saveBlob } from "../shared/download";

type LoadState =
  | { status: "idle" }
  | { status: "loading"; key: string }
  | { status: "ready"; key: string; roster: SelectedPolicyRosterDetail }
  | { status: "denied"; key: string }
  | { status: "missing"; key: string }
  | { status: "error"; key: string; message: string };

function sourceLabel(row: PolicyRosterRow): string {
  if (row.sourceKind === "group") {
    return row.sourceGroupName ? translate("groupSourceGroupName", { sourceGroupName: row.sourceGroupName }) : translate("group");
  }
  return translate("direct");
}

function RosterStateMark({ row, asOfOn }: { row: PolicyRosterRow; asOfOn: string }) {
  if (row.state === "overdue") {
    return <DueText date={row.dueOn} state="overdue" asOf={asOfOn} size="supporting" />;
  }
  return <AuditLifecycleText kind="policy_acknowledgement" state={row.state} size="supporting" />;
}

function RosterRowDetail({ row }: { row: PolicyRosterRow }) {
  const { t } = useTranslation("policies-risks-checks");
  const { t: auditT } = useTranslation("audit-engagements");
  if (row.state === "acknowledged") {
    return (
      <TightStack>
        {row.acknowledgedAt && (
          <Text type="supporting" color="secondary">{auditT("recorded")} <DateText value={row.acknowledgedAt} withTime />
            {row.acknowledgedLanguage
              && ` · ${t("policies.readInLanguage", { language: policyLanguageName(row.acknowledgedLanguage) })}`}
          </Text>
        )}
        {row.revisionDigest && (
          <MachineText type="supporting" color="secondary" title={row.revisionDigest}>
            {truncateMiddle(row.revisionDigest)}
          </MachineText>
        )}
      </TightStack>
    );
  }
  if (row.state === "excluded" || row.state === "not_required") {
    return (
      <Text type="supporting" color="secondary">
        {row.reason || auditT("noReasonRecorded")}
      </Text>
    );
  }
  if (row.state === "overdue") {
    return null;
  }
  if (row.dueOn) {
    return (
      <Text type="supporting" color="secondary">{auditT("due")} <DateText value={row.dueOn} />
      </Text>
    );
  }
  return <Text type="supporting" color="secondary">{auditT("noDueDate")}</Text>;
}

/**
 * Read-only side peek (`InfoDrawer`, DESIGN.md §1.6) inspecting a frozen dated policy
 * acknowledgement roster attached to an audit engagement, with CSV/JSON exports and sibling
 * reviewer feedback drawer triggers.
 */
export default function PolicyRosterInspectDrawer({
  access,
  engagementId,
  rosterId,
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
  rosterId: string | null;
  summary?: SelectedPolicyRosterSummary;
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
  const toast = useActionToast();
  const [load, setLoad] = useState<LoadState>({ status: "idle" });
  const [attempt, setAttempt] = useState(0);
  const [exporting, setExporting] = useState<"csv" | "json" | null>(null);
  const [exportError, setExportError] = useState("");
  const exportController = useRef<AbortController | null>(null);
  const accessRef = useRef(access);
  accessRef.current = access;
  const onAuthFailureRef = useRef(onAuthFailure);
  onAuthFailureRef.current = onAuthFailure;
  const onEngagementMissingRef = useRef(onEngagementMissing);
  onEngagementMissingRef.current = onEngagementMissing;
  const settledRef = useRef<{ key: string; attempt: number } | null>(null);

  const requestKey = rosterId
    ? `${access.workspaceId}:${access.memberId}:${access.role}:${engagementId}:${rosterId}`
    : null;

  useEffect(() => {
    if (!isOpen) {
      exportController.current?.abort();
      exportController.current = null;
      setExporting(null);
    }
  }, [isOpen]);

  useEffect(() => () => {
    exportController.current?.abort();
    exportController.current = null;
  }, []);

  useEffect(() => {
    setExportError("");
    if (requestKey) clearToasts();
  }, [requestKey]);

  useEffect(() => {
    if (!rosterId || !requestKey) {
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

    void fetchEngagementPolicyRoster(
      accessRef.current,
      engagementId,
      rosterId,
      withRequestTimeout(controller.signal),
    ).then(
      (response) => {
        if (controller.signal.aborted) return;
        settledRef.current = { key: requestKey, attempt };
        setLoad({ status: "ready", key: requestKey, roster: response.roster });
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
          message: translate("couldNotLoadThisAcknowledgementRoster"),
        });
      },
    );

    return () => controller.abort();
  }, [attempt, engagementId, isOpen, requestKey, rosterId]);

  const roster = load.status === "ready" && load.key === requestKey ? load.roster : undefined;

  async function handleExport(format: "csv" | "json") {
    if (!roster || exporting) return;
    clearToasts();
    exportController.current?.abort();
    const controller = new AbortController();
    exportController.current = controller;
    setExporting(format);
    setExportError("");
    try {
      const { blob, filename } = await exportEngagementPolicyRoster(
        engagementId,
        roster.id,
        format,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      saveBlob(blob, filename);
      toast.done(format === "csv" ? auditT("rosterExportedAsCSV") : auditT("rosterExportedAsJSON"));
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isPolicyAccessDeniedError(failure)) {
        setExportError(auditT("thisAcknowledgementRosterIsNotSelectedForThisEngagement"));
        return;
      }
      if (isAuthError(failure)) {
        onAuthFailureRef.current(failure);
        return;
      }
      if (isNotFoundError(failure)) {
        onEngagementMissingRef.current();
        return;
      }
      setExportError(auditT("couldNotExportThisAcknowledgementRosterTryAgain"));
    } finally {
      if (exportController.current === controller) exportController.current = null;
      if (!controller.signal.aborted) setExporting(null);
    }
  }

  const columns = useMemo<TableColumn<PolicyRosterRow>[]>(() => {
    const asOfOn = roster?.asOfOn ?? summary?.asOfOn ?? "";
    return [
      {
        key: "person",
        header: auditT("person"),
        width: proportional(1.1),
        renderCell: (row) => (
          <ItemLines
            lead={
              <Person
                person={{ id: row.memberId ?? row.personId, displayName: row.displayName }}
                inline
              />
            }
            supporting={
              <InlineFacts
                items={[
                  row.email ?? undefined,
                  sourceLabel(row),
                ]}
              />
            }
          />
        ),
      },
      {
        key: "state",
        header: auditT("state"),
        width: proportional(1),
        renderCell: (row) => (
          <ItemLines
            lead={<RosterStateMark row={row} asOfOn={asOfOn} />}
            supporting={<RosterRowDetail row={row} />}
          />
        ),
      },
    ];
  }, [auditT, roster?.asOfOn, summary?.asOfOn]);

  const narrowColumns = useMemo<TableColumn<PolicyRosterRow>[]>(() => {
    const asOfOn = roster?.asOfOn ?? summary?.asOfOn ?? "";
    return [
      {
        key: "recipient",
        header: auditT("recipient"),
        width: proportional(1),
        renderCell: (row) => (
          <ItemLines
            lead={
              <Person
                person={{ id: row.memberId ?? row.personId, displayName: row.displayName }}
                inline
              />
            }
            supporting={
              <InlineFacts
                items={[
                  row.email ?? undefined,
                  sourceLabel(row),
                ]}
              />
            }
          >
            <RosterStateMark row={row} asOfOn={asOfOn} />
            <RosterRowDetail row={row} />
          </ItemLines>
        ),
      },
    ];
  }, [auditT, roster?.asOfOn, summary?.asOfOn]);

  const title = roster?.policyTitle ?? summary?.policyTitle ?? auditT("acknowledgementRoster");
  const revision = roster?.revision ?? summary?.revision;
  const roundNumber = roster?.roundNumber ?? summary?.roundNumber ?? null;
  const asOfOn = roster?.asOfOn ?? summary?.asOfOn;
  const subtitle = revision !== undefined && asOfOn
    ? auditT("versionRevisionValueAsOfAsOfOn", { revision: inlineCount(revision), value: roundNumber !== null ? translate("roundSuffix", { roundNumber }) : "", asOfOn: formatDate(asOfOn) })
    : auditT("frozenAcknowledgementRoster");
  const feedbackTarget: PolicyFeedbackTarget | undefined = roster
    ? { kind: "policy_roster", policyRosterId: roster.id }
    : undefined;
  const feedbackLabel = roster ? pinnedPolicyRosterLabel(roster) : title;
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
      isOpen={isOpen && Boolean(rosterId)}
      onClose={onClose}
      isBusy={exporting !== null}
      wholeTimes
      footer={footer}
    >
      {(!requestKey || load.status === "idle" || (load.status === "loading" && load.key === requestKey)) && (
        <PeekSkeleton label={auditT("loadingAcknowledgementRoster")} />
      )}

      {load.status === "denied" && load.key === requestKey && (
        <EmptyState
          isCompact
          headingLevel={3}
          title={auditT("acknowledgementRosterNotSelected")}
          description={auditT("thisAcknowledgementRosterIsNotIncludedInThisEngagement")}
        />
      )}

      {load.status === "missing" && load.key === requestKey && (
        <PeekNotFound title={auditT("acknowledgementRosterUnavailable")} description={auditT("thisPinnedAcknowledgementRosterCouldNotBeFoundIn")} />
      )}

      {load.status === "error" && load.key === requestKey && (
        <PageFailure
          kind="load"
          title={load.message}
          onRetry={() => setAttempt((value) => value + 1)}
        />
      )}

      {roster && (
        <>
          <PeekBlock
            title={auditT("rosterSummary")}
            actions={(
              <Actions stretchBelow="narrow">
                <Button
                  label={auditT("exportCSV")}
                  variant="secondary"
                  isLoading={exporting === "csv"}
                  isDisabled={exporting !== null}
                  onClick={() => void handleExport("csv")}
                />
                <Button
                  label={auditT("exportJSON")}
                  variant="secondary"
                  isLoading={exporting === "json"}
                  isDisabled={exporting !== null}
                  onClick={() => void handleExport("json")}
                />
              </Actions>
            )}
          >
            <Facts placement="stack" aria-label={auditT("acknowledgementRosterDetails")}>
              <MetadataListItem label={auditT("asOfUTC")}>
                <DateText value={roster.asOfOn} />
              </MetadataListItem>
              <MetadataListItem label={auditT("acknowledged")}>
                <Text hasTabularNumbers>
                  {auditT("countOfTotal", { value: inlineCount(roster.counts.acknowledged), total: inlineCount(roster.counts.requiredTotal) })}
                </Text>
              </MetadataListItem>
              <MetadataListItem label={auditT("overdue")}>
                <Text hasTabularNumbers>{roster.counts.overdue}</Text>
              </MetadataListItem>
              <MetadataListItem label={auditT("excludedNotRequired")}>
                <Text hasTabularNumbers>
                  {auditT("rosterCounts", { excluded: inlineCount(roster.counts.excluded), optional: inlineCount(roster.counts.notRequired) })}</Text>
              </MetadataListItem>
              <MetadataListItem label={auditT("fingerprints")}>
                <TightStack>
                  <InlineRow>
                    <Text type="supporting" color="secondary">{auditT("roster")}</Text>
                    <Identifier value={roster.rosterDigest} label={auditT("acknowledgementRosterFingerprint")} />
                  </InlineRow>
                  <InlineRow>
                    <Text type="supporting" color="secondary">{auditT("revision")}</Text>
                    <Identifier value={roster.revisionDigest} label={auditT("policyRevisionFingerprint")} />
                  </InlineRow>
                </TightStack>
              </MetadataListItem>
            </Facts>

            {exportError && <Banner status="error" role="alert" title={exportError} />}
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
              <Rows kind="log" aria-label={auditT("rosterFollowUps")}>
                {followUps.map((item) => {
                  const replies = item.replyCount > 0
                    ? (translate("counts.reply", { count: item.replyCount, value: inlineCount(item.replyCount) }))
                    : undefined;
                  const metaTitle = [item.authorName, formatDateTime(item.recordedAt), replies].filter(Boolean).join(" · ");
                  return (
                    <ListRow
                      key={item.id}
                      title={(
                        <AuditLifecycleText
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

          <PeekBlock title={auditT("recipientsValue", { value: inlineCount(roster.rows.length) })}>
            {roster.rows.length === 0 ? (
              <EmptyState
                isCompact
                headingLevel={3}
                title={auditT("noRecipientsOnThisRoster")}
                description={auditT("noDistributionAudienceWasRecordedForThisPolicyVersion")}
              />
            ) : (
              <RegisterTable
                kind="log"
                aria-label={auditT("frozenPolicyAcknowledgementRoster")}
                data={roster.rows}
                idKey="personId"
                verticalAlign="top"
                textOverflow="wrap"
                columns={columns}
                narrowColumns={narrowColumns}
              />
            )}
          </PeekBlock>
        </>
      )}
    </InfoDrawer>
  );
}
