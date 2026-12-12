import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { CheckTimestamp } from "../WorkspaceOverview";
import { nonconformityHref } from "../internal-audits/route";
import { Actions, ContentStack, InlineRow, PageFailure, Rows, TightStack } from "../ui/layout";
import { Person, UNKNOWN_MEMBER_LABEL, type PersonRecord } from "../ui/Person";
import { Region } from "../ui/Region";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { feedbackEntryLabel, FeedbackKindText } from "./FeedbackKindText";
import { FeedbackAttachments, FollowUpTurnStateText } from "./FollowUpThreadPanel";
import { formatSelectionLabel, roleLabel, type SelectionTitles } from "./helpers";
import type { AuditFeedbackEvent, FeedbackSelection, FollowUpTurnState } from "./types";

export function EngagementFeedbackSection({
  engagementId,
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
              const menuItems = [
                { label: `Inspect ${selectionLabel}`, onClick: () => onInspectSelection(entry.selection) },
                ...(isException && !linkedNonconformityId && operator && onRaiseNonconformity
                  ? [{ label: "Raise nonconformity", onClick: () => onRaiseNonconformity(entry) }]
                  : []),
              ];
              return (
                <ListItem
                  key={entry.id}
                  align="start"
                  label={
                    turnState ? (
                      <InlineRow>
                        <FeedbackKindText kind={entry.kind} disposition={entry.disposition} />
                        <FollowUpTurnStateText state={turnState} />
                      </InlineRow>
                    ) : (
                      <FeedbackKindText kind={entry.kind} disposition={entry.disposition} />
                    )
                  }
                  endContent={
                    <InlineRow>
                      {targetThreadId && (
                        <Button
                          label={`View thread for ${selectionLabel}`}
                          variant="ghost"
                          onClick={() => onOpenFollowUp(targetThreadId)}
                        >
                          View thread
                        </Button>
                      )}
                      <MoreMenu
                        label={`Actions for ${summary} on ${selectionLabel}`}
                        alignment="end"
                        items={menuItems}
                      />
                    </InlineRow>
                  }
                  description={
                    <TightStack>
                      <FeedbackAuthor
                        memberId={entry.authorMemberId}
                        person={entry.author}
                        displayName={entry.authorDisplayName}
                        secondary={
                          <>
                            {roleLabel(entry.authorRole)}
                            {" · "}
                            <CheckTimestamp value={entry.recordedAt} />
                            {" · "}
                            {selectionLabel}
                          </>
                        }
                      />
                      {entry.message && <WrittenText>{entry.message}</WrittenText>}
                      <FeedbackAttachments engagementId={engagementId} entry={entry} />
                      {isException && linkedNonconformityId && (
                        <Link href={nonconformityHref(linkedNonconformityId)} hasUnderline>
                          View nonconformity
                        </Link>
                      )}
                      {isException && !linkedNonconformityId && operator && onRaiseNonconformity && (
                        <InlineRow vAlign="center">
                          <Text type="supporting" color="secondary">No corrective action yet</Text>
                          <Button
                            label="Raise nonconformity"
                            variant="ghost"
                            onClick={() => onRaiseNonconformity(entry)}
                          />
                        </InlineRow>
                      )}
                    </TightStack>
                  }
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
  secondary?: ReactNode;
}) {
  if (person) return <Person person={person} secondary={secondary} inline />;
  const name = displayName?.trim();
  if (name) return <Person person={{ id: memberId, displayName: name, active: true }} secondary={secondary} inline />;
  return (
    <Text>
      {UNKNOWN_MEMBER_LABEL}
      {secondary && <Text type="supporting" color="secondary">{" · "}{secondary}</Text>}
    </Text>
  );
}
