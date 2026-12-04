import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { CheckTimestamp } from "../WorkspaceOverview";
import { Identifier } from "../ui/Identifier";
import { Person, type PersonRecord } from "../ui/Person";
import { DispositionText } from "../ui/status/DispositionText";
import { FeedbackKindText } from "./FeedbackKindText";
import { formatSelectionLabel, roleLabel, type SelectionTitles } from "./helpers";
import type { AuditFeedbackEvent, FeedbackSelection } from "./types";

export function EngagementFeedbackSection({
  titles,
  entries,
  nextBefore,
  loading,
  loadingMore,
  error,
  onRetry,
  onLoadOlder,
  onInspectSelection,
  onOpenFollowUp,
}: {
  titles: SelectionTitles;
  entries: AuditFeedbackEvent[];
  nextBefore: string | null;
  loading: boolean;
  loadingMore: boolean;
  error: string;
  onRetry: () => void;
  onLoadOlder: () => void;
  onInspectSelection: (selection: FeedbackSelection) => void;
  onOpenFollowUp: (followUpId: string) => void;
}) {
  return (
    <VStack as="section" gap={3} aria-labelledby="feedback-ledger-heading">
      <Heading level={3} id="feedback-ledger-heading">Feedback ledger</Heading>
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
        <List density="balanced" hasDividers edge="flush">
          {entries.map((entry) => {
            const targetThreadId = entry.kind === "follow_up" ? entry.id : entry.followUpId ?? undefined;
            return (
              <ListItem
                key={entry.id}
                label={
                  <HStack gap={2} wrap="wrap" vAlign="center">
                    <FeedbackKindText kind={entry.kind} />
                    {entry.disposition && <DispositionText disposition={entry.disposition} />}
                    <FeedbackAuthor memberId={entry.authorMemberId} person={entry.author} displayName={entry.authorDisplayName} />
                    <Text type="body" color="secondary">{roleLabel(entry.authorRole)}</Text>
                  </HStack>
                }
                description={
                  <VStack as="span" gap={1.5}>
                    {entry.message && <Text className="engagements-pre">{entry.message}</Text>}
                    <Text type="supporting" color="secondary">
                      Item: {formatSelectionLabel(entry.selection, titles)} · <CheckTimestamp value={entry.recordedAt} />
                    </Text>
                    <HStack as="span" gap={2} wrap="wrap">
                      <Button
                        label={`Inspect ${formatSelectionLabel(entry.selection, titles)}`}
                        variant="ghost"
                        size="sm"
                        onClick={() => onInspectSelection(entry.selection)}
                      />
                      {targetThreadId && (
                        <Button
                          label={`Open thread ${targetThreadId}`}
                          variant="secondary"
                          size="sm"
                          onClick={() => onOpenFollowUp(targetThreadId)}
                        />
                      )}
                    </HStack>
                  </VStack>
                }
              />
            );
          })}
        </List>
      )}
      {nextBefore && (
        <Button
          label="Load older feedback"
          variant="secondary"
          size="sm"
          className="engagements-touch-action"
          isLoading={loadingMore}
          onClick={onLoadOlder}
        />
      )}
    </VStack>
  );
}

/** Who recorded a feedback entry: their name, or the member ID when the API has no name for them. */
export function FeedbackAuthor({ memberId, person, displayName }: {
  memberId: string; person?: PersonRecord | null; displayName?: string | null;
}) {
  if (person) return <Person person={person} />;
  const name = displayName?.trim();
  return name
    ? <Person person={{ id: memberId, displayName: name, active: true }} />
    : <Identifier value={memberId} label="member ID" />;
}
