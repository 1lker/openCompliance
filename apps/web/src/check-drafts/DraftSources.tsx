import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { observationDetail } from "../evidence/observationDetail";
import { DateText } from "../ui/DateText";
import { InlineFacts, Rows, TightStack } from "../ui/layout";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import type { CheckDraft } from "./transport";

/** States why a draft cannot be approved as cited; renders nothing for a fully cited draft. */
export function CitationWarning({ draft }: { draft: CheckDraft }) {
  if (draft.citationState === "cited") return null;
  const message = draft.citationState === "uncited"
    ? "This draft cites no source of the check, so it cannot be approved as cited. Dismiss it and draft again."
    : `${draft.unverifiedCitations} ${draft.unverifiedCitations === 1 ? "citation does" : "citations do"} not match a source of this check, so the draft cannot be approved as cited. Dismiss it and draft again.`;
  return (
    <StatusMark
      form="attention"
      label={draft.citationState === "uncited" ? "Uncited" : "Unverified citations"}
      detail={<Text role="note">{message}</Text>}
    />
  );
}

/** The source records the draft cites, beside the draft text. */
export function DraftSources({ draft }: { draft: CheckDraft }) {
  const cited = draft.sources.filter((source) => source.cited);
  return (
    <TightStack>
      <Text type="label" weight="semibold">
        {`Cited sources · ${cited.length} of ${draft.sources.length}`}
      </Text>
      {cited.length > 0 && (
        <Rows>
          {cited.map((source) => (
            <ListItem
              key={source.id}
              label={<Text type="label" weight="semibold">{source.label}</Text>}
              description={(
                <TightStack as="span">
                  <InlineFacts
                    items={[
                      <bdi key="source">{source.source}</bdi>,
                      <DateText key="recorded" value={source.recordedAt} withTime />,
                    ]}
                  />
                  <WrittenText>{observationDetail(source.detail)}</WrittenText>
                </TightStack>
              )}
            />
          ))}
        </Rows>
      )}
    </TightStack>
  );
}
