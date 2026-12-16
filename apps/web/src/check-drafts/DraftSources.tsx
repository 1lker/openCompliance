import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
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
  const { t } = useTranslation("policies-risks-checks");
  if (draft.citationState === "cited") return null;
  const message = draft.citationState === "uncited"
    ? t("drafts.noSource")
    : t("drafts.invalidCitations", {
        count: draft.unverifiedCitations, value: formatInlineCount(draft.unverifiedCitations),
      });
  return (
    <StatusMark
      form="attention"
      label={draft.citationState === "uncited" ? t("drafts.uncited") : t("drafts.unverified")}
      detail={<Text role="note">{message}</Text>}
    />
  );
}

/** The source records the draft cites, beside the draft text. */
export function DraftSources({ draft }: { draft: CheckDraft }) {
  const { t } = useTranslation("policies-risks-checks");
  const cited = draft.sources.filter((source) => source.cited);
  return (
    <TightStack>
      <Text type="label" weight="semibold">
        {t("drafts.sources", { cited: formatInlineCount(cited.length), total: formatInlineCount(draft.sources.length) })}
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
