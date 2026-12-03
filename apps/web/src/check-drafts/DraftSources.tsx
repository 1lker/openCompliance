import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { DateText } from "../ui/DateText";
import type { CheckDraft } from "./transport";

/** States why a draft cannot be approved as cited; renders nothing for a fully cited draft. */
export function CitationWarning({ draft }: { draft: CheckDraft }) {
  if (draft.citationState === "cited") return null;
  const message = draft.citationState === "uncited"
    ? "This draft cites no source of the check, so it cannot be approved as cited. Dismiss it and draft again."
    : `${draft.unverifiedCitations} ${draft.unverifiedCitations === 1 ? "citation does" : "citations do"} not match a source of this check, so the draft cannot be approved as cited. Dismiss it and draft again.`;
  return (
    <HStack gap={1.5} vAlign="start" className="check-draft-warning" role="note">
      <Icon icon="warning" size="sm" color="warning" />
      <Text type="body">{message}</Text>
    </HStack>
  );
}

/** The source records the draft cites, beside the draft text. */
export function DraftSources({ draft }: { draft: CheckDraft }) {
  const cited = draft.sources.filter((source) => source.cited);
  return (
    <VStack gap={2} className="check-draft-sources">
      <Text type="label" weight="semibold">
        {`Cited sources · ${cited.length} of ${draft.sources.length}`}
      </Text>
      {cited.length ? (
        <List density="compact" hasDividers edge="flush">
          {cited.map((source) => (
            <ListItem
              key={source.id}
              label={<Text type="label" weight="semibold">{source.label}</Text>}
              description={(
                <VStack as="span" gap={1}>
                  <Text color="secondary"><span className="observation-detail">{source.detail}</span></Text>
                  <Text type="supporting" color="secondary">
                    <bdi>{source.source}</bdi>{" · "}<DateText value={source.recordedAt} withTime />
                  </Text>
                </VStack>
              )}
            />
          ))}
        </List>
      ) : (
        <Text type="supporting" color="secondary">No source of this check is cited.</Text>
      )}
    </VStack>
  );
}
