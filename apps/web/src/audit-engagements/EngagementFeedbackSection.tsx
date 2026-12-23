import { translate } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { CheckTimestamp } from "../WorkspaceOverview";
import { nonconformityHref } from "../internal-audits/route";
import { formatDateTime } from "../ui/format";
import { Actions, ContentStack, InlineRow, ListRow, PageFailure, ProseMeasure, Rows, TightStack } from "../ui/layout";
import { Person, personName, UnknownPerson, type PersonRecord, type PersonSecondary } from "../ui/Person";
import { Region } from "../ui/Region";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { feedbackEntryLabel, FeedbackKindText } from "./FeedbackKindText";
import { FeedbackAttachments, FollowUpTurnStateText } from "./FollowUpThreadPanel";
import { formatSelectionLabel, roleLabel, type SelectionTitles } from "./helpers";
import type { AuditFeedbackEvent, FeedbackSelection, FollowUpTurnState } from "./types";
import { EmptyState } from "../ui/states";

function feedbackAuthorLabel(entry: AuditFeedbackEvent): string {
  if (entry.author) return personName(entry.author);
  const trimmed = entry.authorDisplayName?.trim();
  return trimmed || translate("unknownMember");
}

export function EngagementFeedbackSection({
  engagementId,
  isTitleHidden = false,
  titles,
  entries,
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
        {entries.length > 0 && (
          <Rows aria-label={auditT("feedbackEntries")}>
            {entries.map((entry) => {
              const selectionLabel = formatSelectionLabel(entry.selection, titles);
              const targetThreadId = entry.kind === "follow_up" ? entry.id : entry.followUpId ?? undefined;
              const turnState = entry.kind === "follow_up" ? followUpStates?.[entry.id] : undefined;
              const isException = entry.kind === "disposition" && entry.disposition === "exception_noted";
              const linkedNonconformityId = isException ? nonconformitiesByFeedbackId?.get(entry.id) : undefined;
              const summary = feedbackEntryLabel(entry.kind, entry.disposition);
              const metaTitle = `${feedbackAuthorLabel(entry)} · ${roleLabel(entry.authorRole)} · ${formatDateTime(entry.recordedAt)} · ${selectionLabel}`;
              const menuItems = [
                { label: auditT("inspectSelectionLabel", { selectionLabel }), onClick: () => onInspectSelection(entry.selection) },
                ...(isException && !linkedNonconformityId && operator && onRaiseNonconformity
                  ? [{ label: auditT("raiseNonconformity"), onClick: () => onRaiseNonconformity(entry) }]
                  : []),
              ];
              const hasBody = Boolean(
                entry.message
                || entry.sourceReference?.trim()
                || entry.attachment
                || (isException && (linkedNonconformityId || (operator && nonconformitiesByFeedbackId && onRaiseNonconformity))),
              );
              return (
                <ListRow
                  key={entry.id}
                  title={(
                    <InlineRow>
                      <FeedbackKindText kind={entry.kind} disposition={entry.disposition} />
                      {turnState && <FollowUpTurnStateText state={turnState} />}
                    </InlineRow>
                  )}
                  onActivate={targetThreadId ? () => onOpenFollowUp(targetThreadId) : undefined}
                  activateHint={targetThreadId ? auditT("viewThreadForSelectionLabel", { selectionLabel }) : undefined}
                  menu={(
                    <MoreMenu
                      label={auditT("actionsForSummaryOnSelectionLabel", { summary, selectionLabel })}
                      alignment="end"
                      items={menuItems}
                    />
                  )}
                  meta={(
                    <FeedbackAuthor
                      memberId={entry.authorMemberId}
                      person={entry.author}
                      displayName={entry.authorDisplayName}
                      secondary={[
                        roleLabel(entry.authorRole),
                        <CheckTimestamp key="recorded" value={entry.recordedAt} />,
                        selectionLabel,
                      ]}
                    />
                  )}
                  wrapMeta
                  metaTitle={metaTitle}
                  body={hasBody ? (
                    <ProseMeasure>
                      <TightStack>
                        {entry.message && <WrittenText>{entry.message}</WrittenText>}
                        <FeedbackAttachments engagementId={engagementId} entry={entry} />
                        {isException && linkedNonconformityId && (
                          <Link href={nonconformityHref(linkedNonconformityId)} color="inherit">{auditT("viewNonconformity")}</Link>
                        )}
                        {isException && nonconformitiesByFeedbackId && !linkedNonconformityId && operator && onRaiseNonconformity && (
                          <Text type="supporting" color="secondary">{auditT("noCorrectiveActionYet")}</Text>
                        )}
                      </TightStack>
                    </ProseMeasure>
                  ) : undefined}
                />
              );
            })}
          </Rows>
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
