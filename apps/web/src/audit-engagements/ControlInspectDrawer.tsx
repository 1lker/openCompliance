import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect } from "react";
import { DateText } from "../ui/DateText";
import { formatDateTime } from "../ui/format";
import { clearToasts } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { Facts, InlineFacts, ListRow, Rows, TightStack } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { DispositionText } from "../ui/status/DispositionText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import {
  pinnedControlLabel,
  type TargetDispositionSummary,
  type TargetFollowUpSummary,
} from "./helpers";
import type { DispositionSelection, SelectedControl } from "./types";

/**
 * Read-only side peek (`InfoDrawer`, DESIGN.md §1.6) inspecting a control register record at the
 * exact revision pinned to an audit engagement, rendered directly from the loaded engagement
 * detail. Reviewer disposition & follow-up forms open as a sibling `FormDrawer` owned by
 * `EngagementDetailSheet`, never nested inside this drawer.
 */
export default function ControlInspectDrawer({
  control,
  isOpen,
  canReview,
  canRespond,
  disposition,
  followUps,
  onClose,
  onRecordDisposition,
  onOpenFollowUpDrawer,
  onViewFollowUpThread,
}: {
  control: SelectedControl | null;
  isOpen: boolean;
  canReview: boolean;
  canRespond: boolean;
  disposition?: TargetDispositionSummary;
  followUps: readonly TargetFollowUpSummary[];
  onClose: () => void;
  onRecordDisposition: (target: DispositionSelection, label: string) => void;
  onOpenFollowUpDrawer: (target: DispositionSelection, label: string) => void;
  onViewFollowUpThread: (followUpId: string) => void;
}) {
  const controlKey = control ? `${control.controlId}:${control.revision}` : null;

  useEffect(() => {
    if (controlKey) clearToasts();
  }, [controlKey]);

  const title = control?.title ?? "Pinned control revision";
  const subtitle = control ? `Revision ${control.revision} · Pinned control` : "Pinned control";
  const feedbackTarget: DispositionSelection | undefined = control
    ? { kind: "control", controlId: control.controlId, revision: control.revision }
    : undefined;
  const feedbackLabel = control ? pinnedControlLabel(control) : title;
  const footer = canReview && feedbackTarget ? (
    <>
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
    </>
  ) : undefined;

  return (
    <InfoDrawer
      title={title}
      subtitle={subtitle}
      isOpen={isOpen && Boolean(control)}
      onClose={onClose}
      wholeTimes
      footer={footer}
    >
      {control && (
        <>
          <PeekBlock title="Revision details">
            <Facts placement="stack" aria-label="Pinned control details">
              <MetadataListItem label="Applicability">
                <Text>{control.applicability === "excluded" ? "Excluded" : "Applicable"}</Text>
              </MetadataListItem>
              <MetadataListItem label="Owner">
                <Person person={control.owner} inline />
              </MetadataListItem>
              <MetadataListItem label="Next review">
                <DateText value={control.nextReviewOn} />
              </MetadataListItem>
              <MetadataListItem label="Revised">
                <DateText value={control.revisedAt} withTime />
              </MetadataListItem>
              <MetadataListItem label="Revision fingerprint">
                <Identifier value={control.revisionDigest} label="control revision fingerprint" />
              </MetadataListItem>
            </Facts>
          </PeekBlock>

          <PeekBlock title="Objective">
            <WrittenText>{control.objective}</WrittenText>
          </PeekBlock>

          <PeekBlock title="Scope">
            <WrittenText>{control.scope}</WrittenText>
          </PeekBlock>

          {control.applicabilityRationale && (
            <PeekBlock title="Applicability rationale">
              <WrittenText>{control.applicabilityRationale}</WrittenText>
            </PeekBlock>
          )}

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
              <Rows kind="log" aria-label="Control follow-ups">
                {followUps.map((item) => {
                  const replies = item.replyCount > 0
                    ? (item.replyCount === 1 ? "1 reply" : `${item.replyCount} replies`)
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
                      activateLabel={canRespond && !item.resolved ? "Respond" : "Open thread"}
                    />
                  );
                })}
              </Rows>
            )}
          </PeekBlock>
        </>
      )}
    </InfoDrawer>
  );
}
