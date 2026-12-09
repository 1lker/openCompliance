import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ListItem } from "@astryxdesign/core/List";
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
import { formatDate } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import { Actions, Facts, InlineFacts, InlineRow, ItemLines, MachineText, RegisterTable, Rows, TightStack } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { DispositionText } from "../ui/status/DispositionText";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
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

type LoadState =
  | { status: "idle" }
  | { status: "loading"; key: string }
  | { status: "ready"; key: string; roster: SelectedPolicyRosterDetail }
  | { status: "denied"; key: string }
  | { status: "missing"; key: string }
  | { status: "error"; key: string; message: string };

function sourceLabel(row: PolicyRosterRow): string {
  if (row.sourceKind === "group") {
    return row.sourceGroupName ? `Group: ${row.sourceGroupName}` : "Group";
  }
  return "Direct";
}

function RosterStateMark({ row, asOfOn }: { row: PolicyRosterRow; asOfOn: string }) {
  if (row.state === "overdue") {
    return <DueText date={row.dueOn} state="overdue" asOf={asOfOn} size="supporting" />;
  }
  return <LifecycleText kind="policy_acknowledgement" state={row.state} size="supporting" />;
}

function RosterRowDetail({ row }: { row: PolicyRosterRow }) {
  if (row.state === "acknowledged") {
    return (
      <TightStack>
        {row.acknowledgedAt && (
          <Text type="supporting" color="secondary">
            Recorded <DateText value={row.acknowledgedAt} withTime />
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
        {row.reason || "No reason recorded"}
      </Text>
    );
  }
  if (row.state === "overdue") {
    return null;
  }
  if (row.dueOn) {
    return (
      <Text type="supporting" color="secondary">
        Due <DateText value={row.dueOn} />
      </Text>
    );
  }
  return <Text type="supporting" color="secondary">No due date</Text>;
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
          message: "Could not load this acknowledgement roster.",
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
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = filename;
      anchor.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
      toast.done(format === "csv" ? "Roster exported as CSV" : "Roster exported as JSON");
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isPolicyAccessDeniedError(failure)) {
        setExportError("This acknowledgement roster is not selected for this engagement.");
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
      setExportError("Could not export this acknowledgement roster. Try again.");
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
        header: "Person",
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
        header: "State",
        width: proportional(1),
        renderCell: (row) => (
          <ItemLines
            lead={<RosterStateMark row={row} asOfOn={asOfOn} />}
            supporting={<RosterRowDetail row={row} />}
          />
        ),
      },
    ];
  }, [roster?.asOfOn, summary?.asOfOn]);

  const narrowColumns = useMemo<TableColumn<PolicyRosterRow>[]>(() => {
    const asOfOn = roster?.asOfOn ?? summary?.asOfOn ?? "";
    return [
      {
        key: "recipient",
        header: "Recipient",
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
  }, [roster?.asOfOn, summary?.asOfOn]);

  const title = roster?.policyTitle ?? summary?.policyTitle ?? "Acknowledgement roster";
  const revision = roster?.revision ?? summary?.revision;
  const roundNumber = roster?.roundNumber ?? summary?.roundNumber ?? null;
  const asOfOn = roster?.asOfOn ?? summary?.asOfOn;
  const subtitle = revision !== undefined && asOfOn
    ? `Version ${revision}${roundNumber !== null ? ` · Round ${roundNumber}` : ""} · As of ${formatDate(asOfOn)}`
    : "Frozen acknowledgement roster";
  const feedbackTarget: PolicyFeedbackTarget | undefined = roster
    ? { kind: "policy_roster", policyRosterId: roster.id }
    : undefined;
  const feedbackLabel = roster ? pinnedPolicyRosterLabel(roster) : title;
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
      isOpen={isOpen && Boolean(rosterId)}
      onClose={onClose}
      isBusy={exporting !== null}
      wholeTimes
      footer={footer}
    >
      {(!requestKey || load.status === "idle" || (load.status === "loading" && load.key === requestKey)) && (
        <PeekSkeleton label="Loading acknowledgement roster" />
      )}

      {load.status === "denied" && load.key === requestKey && (
        <EmptyState
          isCompact
          headingLevel={3}
          title="Acknowledgement roster not selected"
          description="This acknowledgement roster is not included in this engagement, so its recipient records are not available."
        />
      )}

      {load.status === "missing" && load.key === requestKey && (
        <EmptyState
          isCompact
          headingLevel={3}
          title="Acknowledgement roster unavailable"
          description="This pinned acknowledgement roster could not be found in your current scope."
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

      {roster && (
        <>
          <PeekBlock
            title="Roster summary"
            actions={(
              <Actions stretchBelow="narrow">
                <Button
                  label="Export CSV"
                  variant="secondary"
                  isLoading={exporting === "csv"}
                  isDisabled={exporting !== null}
                  onClick={() => void handleExport("csv")}
                />
                <Button
                  label="Export JSON"
                  variant="secondary"
                  isLoading={exporting === "json"}
                  isDisabled={exporting !== null}
                  onClick={() => void handleExport("json")}
                />
              </Actions>
            )}
          >
            <Facts placement="stack" aria-label="Acknowledgement roster details">
              <MetadataListItem label="As of (UTC)">
                <DateText value={roster.asOfOn} />
              </MetadataListItem>
              <MetadataListItem label="Acknowledged">
                <Text hasTabularNumbers>
                  {roster.counts.acknowledged} of {roster.counts.requiredTotal}
                </Text>
              </MetadataListItem>
              <MetadataListItem label="Overdue">
                <Text hasTabularNumbers>{roster.counts.overdue}</Text>
              </MetadataListItem>
              <MetadataListItem label="Excluded / Not required">
                <Text hasTabularNumbers>
                  {roster.counts.excluded} excluded · {roster.counts.notRequired} not required
                </Text>
              </MetadataListItem>
              <MetadataListItem label="Fingerprints">
                <TightStack>
                  <InlineRow>
                    <Text type="supporting" color="secondary">Roster</Text>
                    <Identifier value={roster.rosterDigest} label="acknowledgement roster fingerprint" />
                  </InlineRow>
                  <InlineRow>
                    <Text type="supporting" color="secondary">Revision</Text>
                    <Identifier value={roster.revisionDigest} label="policy revision fingerprint" />
                  </InlineRow>
                </TightStack>
              </MetadataListItem>
            </Facts>

            {exportError && <Banner status="error" role="alert" title={exportError} />}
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
              <Rows kind="log" aria-label="Roster follow-ups">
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

          <PeekBlock title={`Recipients (${roster.rows.length})`}>
            {roster.rows.length === 0 ? (
              <EmptyState
                isCompact
                headingLevel={3}
                title="No recipients on this roster"
                description="No distribution audience was recorded for this policy version as of this date."
              />
            ) : (
              <RegisterTable
                kind="log"
                aria-label="Frozen policy acknowledgement roster"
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
