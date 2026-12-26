import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { CheckTimestamp } from "../WorkspaceOverview";
import { nonconformityHref } from "../internal-audits/route";
import { Actions, ContentStack, PageFailure, Timeline, TimelineEntry, type TimelineEntryProps } from "../ui/layout";
import { Person, UnknownPerson, type PersonRecord, type PersonSecondary } from "../ui/Person";
import { Region } from "../ui/Region";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { feedbackEntryLabel, FeedbackKindText } from "./FeedbackKindText";
import { FeedbackAttachments, FollowUpTurnStateText } from "./FollowUpThreadPanel";
import { formatSelectionLabel, roleLabel, type SelectionTitles } from "./helpers";
import type { AuditFeedbackEvent, FeedbackSelection, FollowUpTurnState } from "./types";
import { EmptyState } from "../ui/states";

/** An entry's sign: a review's outcome, or a question, an answer and its end. */
function feedbackSign({ kind, disposition }: AuditFeedbackEvent): Pick<TimelineEntryProps, "icon" | "tone"> {
  if (kind === "follow_up" || kind === "response") return { icon: "oc:markChat" };
  if (kind === "resolution") return { icon: "oc:statusOn", tone: "success" };
  if (disposition === "accepted") return { icon: "oc:approved", tone: "success" };
  return { icon: "oc:needsAttention", tone: "warning" };
}

export function EngagementFeedbackSection({
  engagementId,
  isTitleHidden = false,
  titles,
  entries,
  shownInThread,
  followUpStates,
  nextBefore,
  loading,
  loadingMore,
  error,
  operator = false,
  nonconformitiesByFeedbackId,
  headingLevel = 2,
  onRetry,
  onLoadOlder,
  onInspectSelection,
  onOpenFollowUp,
  onRaiseNonconformity,
}: {
  engagementId: string;
  /** The ledger is the first region under the Reviewer feedback tab, so its title would only repeat the tab. */
  isTitleHidden?: boolean;
  titles: SelectionTitles;
  entries: AuditFeedbackEvent[];
  /** Entries the open follow-up thread above already shows. */
  shownInThread: ReadonlySet<string>;
  followUpStates?: Readonly<Record<string, FollowUpTurnState>>;
  nextBefore: string | null;
  loading: boolean;
  loadingMore: boolean;
  error: string;
  operator?: boolean;
  /** The corrective action raised from each disposition; left out when the member may not read them. */
  nonconformitiesByFeedbackId?: ReadonlyMap<string, string>;
  headingLevel?: 2 | 3;
  onRetry: () => void;
  onLoadOlder: () => void;
  onInspectSelection: (selection: FeedbackSelection) => void;
  onOpenFollowUp: (followUpId: string) => void;
  onRaiseNonconformity?: (entry: AuditFeedbackEvent) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const listedEntries = entries.filter((entry) => !shownInThread.has(entry.id));
  if (entries.length > 0 && listedEntries.length === 0 && !nextBefore && !error) return null;
  return (
    <Region
      title={auditT("reviewerFeedback")}
      headingId="feedback-ledger-heading"
      level={headingLevel}
      isTitleHidden={isTitleHidden}
    >
      <ContentStack>
        {loading && entries.length === 0 && <RegionSkeleton label={auditT("loadingReviewerFeedback")} rows={3} />}
        {error && (
          <PageFailure
            kind="load"
            title={error}
            onRetry={onRetry}
          />
        )}
        {!loading && !error && entries.length === 0 && (
          <EmptyState variant="first-use">{auditT("noFeedbackEventsHaveBeenRecordedForThisEngagement")}</EmptyState>
        )}
        {listedEntries.length > 0 && (
          <Timeline aria-label={auditT("feedbackEntries")}>
            {listedEntries.map((entry) => {
              const selectionLabel = formatSelectionLabel(entry.selection, titles);
              const targetThreadId = entry.kind === "follow_up" ? entry.id : entry.followUpId ?? undefined;
              const turnState = entry.kind === "follow_up" ? followUpStates?.[entry.id] : undefined;
              const isException = entry.kind === "disposition" && entry.disposition === "exception_noted";
              const linkedNonconformityId = isException ? nonconformitiesByFeedbackId?.get(entry.id) : undefined;
              const summary = feedbackEntryLabel(entry.kind, entry.disposition);
              const menuItems = [
                { label: auditT("inspectSelectionLabel", { selectionLabel }), onClick: () => onInspectSelection(entry.selection) },
                ...(isException && !linkedNonconformityId && operator && onRaiseNonconformity
                  ? [{ label: auditT("raiseNonconformity"), onClick: () => onRaiseNonconformity(entry) }]
                  : []),
              ];
              return (
                <TimelineEntry
                  key={entry.id}
                  {...feedbackSign(entry)}
                  title={selectionLabel}
                  onActivate={targetThreadId ? () => onOpenFollowUp(targetThreadId) : undefined}
                  activateLabel={auditT("viewThreadForSelectionLabel", { selectionLabel })}
                  status={(
                    <>
                      <FeedbackKindText kind={entry.kind} disposition={entry.disposition} />
                      {turnState && <FollowUpTurnStateText state={turnState} />}
                    </>
                  )}
                  by={[
                    <FeedbackAuthor key="by" memberId={entry.authorMemberId} person={entry.author} displayName={entry.authorDisplayName} />,
                    roleLabel(entry.authorRole),
                  ]}
                  at={<CheckTimestamp value={entry.recordedAt} />}
                  menu={(
                    <MoreMenu
                      label={auditT("actionsForSummaryOnSelectionLabel", { summary, selectionLabel })}
                      alignment="end"
                      items={menuItems}
                    />
                  )}
                >
                  {entry.message && <WrittenText as="p">{entry.message}</WrittenText>}
                  <FeedbackAttachments engagementId={engagementId} entry={entry} />
                  {isException && linkedNonconformityId && (
                    <Link href={nonconformityHref(linkedNonconformityId)} color="inherit">{auditT("viewNonconformity")}</Link>
                  )}
                  {isException && nonconformitiesByFeedbackId && !linkedNonconformityId && operator && onRaiseNonconformity && (
                    <Text type="supporting" color="secondary">{auditT("noCorrectiveActionYet")}</Text>
                  )}
                </TimelineEntry>
              );
            })}
          </Timeline>
        )}
        {nextBefore && (
          <Actions stretchBelow="narrow">
            <Button
              label={auditT("loadOlderFeedback")}
              variant="secondary"
              isLoading={loadingMore}
              onClick={onLoadOlder}
            />
          </Actions>
        )}
      </ContentStack>
    </Region>
  );
}

/**
 * Who recorded a feedback entry, with inline supporting facts (relationship, timestamp, item) on the
 * same baseline so the relationship label never wraps onto its own line.
 */
export function FeedbackAuthor({ memberId, person, displayName, secondary }: {
  memberId: string;
  person?: PersonRecord | null;
  displayName?: string | null;
  secondary?: PersonSecondary;
}) {
  if (person) return <Person person={person} secondary={secondary} inline />;
  const name = displayName?.trim();
  if (name) return <Person person={{ id: memberId, displayName: name, active: true }} secondary={secondary} inline />;
  return <UnknownPerson secondary={secondary} inline />;
}
