import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { CheckTimestamp } from "../WorkspaceOverview";
import { nonconformityHref } from "../internal-audits/route";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { Person, UNKNOWN_MEMBER_LABEL, type PersonRecord } from "../ui/Person";
import { Region } from "../ui/Region";
import { WrittenText } from "../ui/WrittenText";
import { feedbackEntryLabel, FeedbackKindText } from "./FeedbackKindText";
import { formatSelectionLabel, roleLabel, type SelectionTitles } from "./helpers";
import type { AuditFeedbackEvent, FeedbackSelection } from "./types";

export function EngagementFeedbackSection({
  titles,
  entries,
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
  titles: SelectionTitles;
  entries: AuditFeedbackEvent[];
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
  const narrow = useIsNarrow();
  return (
    <Region
      title="Feedback ledger"
      headingId="feedback-ledger-heading"
      level={headingLevel}
      meta={entries.length > 0 ? (entries.length === 1 ? "1 entry" : `${entries.length} entries`) : undefined}
    >
      <VStack gap={3}>
        {loading && entries.length === 0 && <Spinner label="Loading feedback ledger" />}
        {error && (
          <Banner
            status="error"
            role="alert"
            title={error}
            endContent={<Button label="Retry" onClick={onRetry} />}
          />
        )}
        {!loading && !error && entries.length === 0 && (
          <Text as="p" color="secondary">No feedback events have been recorded for this engagement.</Text>
        )}
        {entries.length > 0 && (
          <List hasDividers edge="flush" aria-label="Feedback entries">
            {entries.map((entry) => {
              const selectionLabel = formatSelectionLabel(entry.selection, titles);
              const targetThreadId = entry.kind === "follow_up" ? entry.id : entry.followUpId ?? undefined;
              const isException = entry.kind === "disposition" && entry.disposition === "exception_noted";
              const linkedNonconformityId = isException ? nonconformitiesByFeedbackId?.get(entry.id) : undefined;
              const summary = feedbackEntryLabel(entry.kind, entry.disposition);
              const menuItems = [
                { label: `Inspect ${selectionLabel}`, onClick: () => onInspectSelection(entry.selection) },
                ...(targetThreadId
                  ? [{ label: `Open thread ${targetThreadId}`, onClick: () => onOpenFollowUp(targetThreadId) }]
                  : []),
                ...(isException && !linkedNonconformityId && operator && onRaiseNonconformity
                  ? [{ label: "Raise nonconformity", onClick: () => onRaiseNonconformity(entry) }]
                  : []),
              ];
              return (
                <ListItem
                  key={entry.id}
                  align="start"
                  label={<FeedbackKindText kind={entry.kind} disposition={entry.disposition} />}
                  endContent={
                    <MoreMenu
                      label={`Actions for ${summary} on ${selectionLabel}`}
                      alignment="end"
                      items={menuItems}
                    />
                  }
                  description={
                    <VStack gap={1.5}>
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
                      {isException && linkedNonconformityId && (
                        <Link href={nonconformityHref(linkedNonconformityId)} hasUnderline>
                          View nonconformity
                        </Link>
                      )}
                    </VStack>
                  }
                />
              );
            })}
          </List>
        )}
        {nextBefore && (
          <VStack hAlign={narrow ? "stretch" : "start"}>
            <Button
              label="Load older feedback"
              variant="secondary"
              width={narrow ? "100%" : undefined}
              isLoading={loadingMore}
              onClick={onLoadOlder}
            />
          </VStack>
        )}
      </VStack>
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
    <Text type="body" className="oc-person-text">
      {UNKNOWN_MEMBER_LABEL}
      {secondary && <Text type="supporting" color="secondary">{" · "}{secondary}</Text>}
    </Text>
  );
}
