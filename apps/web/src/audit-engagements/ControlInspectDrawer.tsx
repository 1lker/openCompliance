import { translate, inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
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
  const { t: auditT } = useTranslation("audit-engagements");
  const controlKey = control ? `${control.controlId}:${control.revision}` : null;

  useEffect(() => {
    if (controlKey) clearToasts();
  }, [controlKey]);

  const title = control?.title ?? auditT("pinnedControlRevision");
  const subtitle = control ? auditT("revisionRevisionPinnedControl", { revision: inlineCount(control.revision) }) : auditT("pinnedControl");
  const feedbackTarget: DispositionSelection | undefined = control
    ? { kind: "control", controlId: control.controlId, revision: control.revision }
    : undefined;
  const feedbackLabel = control ? pinnedControlLabel(control) : title;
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
      isOpen={isOpen && Boolean(control)}
      onClose={onClose}
      wholeTimes
      footer={footer}
    >
      {control && (
        <>
          <PeekBlock title={auditT("revisionDetails")}>
            <Facts placement="stack" aria-label={auditT("pinnedControlDetails")}>
              <MetadataListItem label={auditT("applicability")}>
                <Text>{control.applicability === "excluded" ? auditT("excluded") : auditT("applicable")}</Text>
              </MetadataListItem>
              <MetadataListItem label={auditT("owner")}>
                <Person person={control.owner} inline />
              </MetadataListItem>
              <MetadataListItem label={auditT("nextReview")}>
                <DateText value={control.nextReviewOn} />
              </MetadataListItem>
              <MetadataListItem label={auditT("revised")}>
                <DateText value={control.revisedAt} withTime />
              </MetadataListItem>
              <MetadataListItem label={auditT("revisionFingerprint")}>
                <Identifier value={control.revisionDigest} label={auditT("controlRevisionFingerprint")} />
              </MetadataListItem>
            </Facts>
          </PeekBlock>

          <PeekBlock title={auditT("objective")}>
            <WrittenText>{control.objective}</WrittenText>
          </PeekBlock>

          <PeekBlock title={auditT("scope")}>
            <WrittenText>{control.scope}</WrittenText>
          </PeekBlock>

          {control.applicabilityRationale && (
            <PeekBlock title={auditT("applicabilityRationale")}>
              <WrittenText>{control.applicabilityRationale}</WrittenText>
            </PeekBlock>
          )}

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
              <Rows kind="log" aria-label={auditT("controlFollowUps")}>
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
        </>
      )}
    </InfoDrawer>
  );
}
