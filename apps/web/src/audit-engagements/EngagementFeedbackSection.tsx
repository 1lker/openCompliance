import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { CheckTimestamp } from "../WorkspaceOverview";
import { nonconformityHref } from "../internal-audits/route";
import { formatDateTime } from "../ui/format";
import { Actions, ContentStack, ListRow, PageFailure, ProseMeasure, Rows, TightStack } from "../ui/layout";
import { Person, personName, UNKNOWN_MEMBER_LABEL, UnknownPerson, type PersonRecord, type PersonSecondary } from "../ui/Person";
import { Region } from "../ui/Region";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { feedbackEntryLabel, FeedbackKindText } from "./FeedbackKindText";
import { FeedbackAttachments, FollowUpTurnStateText } from "./FollowUpThreadPanel";
import { formatSelectionLabel, roleLabel, type SelectionTitles } from "./helpers";
import type { AuditFeedbackEvent, FeedbackSelection, FollowUpTurnState } from "./types";

function feedbackAuthorLabel(entry: AuditFeedbackEvent): string {
  if (entry.author) return personName(entry.author);
  const trimmed = entry.authorDisplayName?.trim();
  return trimmed || UNKNOWN_MEMBER_LABEL;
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
  nonconformitiesByFeedbackId?: ReadonlyMap<string, string>;
  headingLevel?: 2 | 3;
  onRetry: () => void;
  onLoadOlder: () => void;
  onInspectSelection: (selection: FeedbackSelection) => void;
  onOpenFollowUp: (followUpId: string) => void;
  onRaiseNonconformity?: (entry: AuditFeedbackEvent) => void;
}) {
  return (
    <Region
      title="Reviewer feedback"
      headingId="feedback-ledger-heading"
      level={headingLevel}
      isTitleHidden={isTitleHidden}
      meta={entries.length > 0 ? (entries.length === 1 ? "1 entry" : `${entries.length} entries`) : undefined}
    >
      <ContentStack>
        {loading && entries.length === 0 && <RegionSkeleton label="Loading reviewer feedback" rows={3} />}
        {error && (
          <PageFailure
            kind="load"
            title={error}
            onRetry={onRetry}
          />
        )}
        {!loading && !error && entries.length === 0 && (
          <Text as="p" color="secondary">No feedback events have been recorded for this engagement.</Text>
        )}
        {entries.length > 0 && (
          <Rows aria-label="Feedback entries">
            {entries.map((entry) => {
              const selectionLabel = formatSelectionLabel(entry.selection, titles);
              const targetThreadId = entry.kind === "follow_up" ? entry.id : entry.followUpId ?? undefined;
              const turnState = entry.kind === "follow_up" ? followUpStates?.[entry.id] : undefined;
              const isException = entry.kind === "disposition" && entry.disposition === "exception_noted";
              const linkedNonconformityId = isException ? nonconformitiesByFeedbackId?.get(entry.id) : undefined;
              const summary = feedbackEntryLabel(entry.kind, entry.disposition);
              const metaTitle = `${feedbackAuthorLabel(entry)} · ${roleLabel(entry.authorRole)} · ${formatDateTime(entry.recordedAt)} · ${selectionLabel}`;
              const menuItems = [
                { label: `Inspect ${selectionLabel}`, onClick: () => onInspectSelection(entry.selection) },
                ...(isException && !linkedNonconformityId && operator && onRaiseNonconformity
                  ? [{ label: "Raise nonconformity", onClick: () => onRaiseNonconformity(entry) }]
                  : []),
              ];
              const hasBody = Boolean(
                entry.message
                || entry.sourceReference?.trim()
                || entry.attachment
                || (isException && (linkedNonconformityId || (operator && onRaiseNonconformity))),
              );
              return (
                <ListRow
                  key={entry.id}
                  title={<FeedbackKindText kind={entry.kind} disposition={entry.disposition} />}
                  status={turnState ? <FollowUpTurnStateText state={turnState} /> : undefined}
                  onActivate={targetThreadId ? () => onOpenFollowUp(targetThreadId) : undefined}
                  activateHint={targetThreadId ? `View thread for ${selectionLabel}` : undefined}
                  menu={(
                    <MoreMenu
                      label={`Actions for ${summary} on ${selectionLabel}`}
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
                  metaTitle={metaTitle}
                  body={hasBody ? (
                    <ProseMeasure>
                      <TightStack>
                        {entry.message && <WrittenText>{entry.message}</WrittenText>}
                        <FeedbackAttachments engagementId={engagementId} entry={entry} />
                        {isException && linkedNonconformityId && (
                          <Link href={nonconformityHref(linkedNonconformityId)} color="inherit">
                            View nonconformity
                          </Link>
                        )}
                        {isException && !linkedNonconformityId && operator && onRaiseNonconformity && (
                          <Text type="supporting" color="secondary">No corrective action yet</Text>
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
              label="Load older feedback"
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
