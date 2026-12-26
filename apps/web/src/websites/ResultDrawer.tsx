import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { CountedResult, useCountedRow } from "../connectors/countedRows";
import { testTitle } from "../i18n/testTitles";
import { DateText } from "../ui/DateText";
import { ContentStack, TightStack } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import type { WebsiteResult } from "./transport";
import { websiteResultRow } from "./websiteResultRow";

/** One result with what the website answered, and how to fix it when failing. */
export default function ResultDrawer({ website, result, exampleNoteShownInList, onClose }: {
  website: string | undefined;
  result: WebsiteResult | undefined;
  exampleNoteShownInList: boolean;
  onClose: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const judge = useCountedRow();
  const needsFix = result?.outcome === "failed" || result?.outcome === "insufficient_evidence";
  return (
    <InfoDrawer isOpen={result !== undefined} title={result ? testTitle(result.title) : ""} subtitle={website} onClose={onClose}>
      {result && (
        <>
          <PeekBlock title={t("providers.common.result")}>
            <Text color="secondary">{result.statement}</Text>
            <TightStack>
              <CountedResult row={judge(websiteResultRow(website ?? "", result))} />
              {!exampleNoteShownInList && <Text>{result.description}</Text>}
              <Text type="supporting" color="secondary">{t("providers.common.checked")} <DateText value={result.checkedAt} withTime /></Text>
            </TightStack>
            {result.outcome === "insufficient_evidence" && (
              <Text as="p" color="secondary">{t("providers.websites.thisIsNotAPass")}</Text>
            )}
          </PeekBlock>
          <PeekBlock title={t("providers.websites.answersAsRead")}>
            <ContentStack>
              {result.observations.map((observation, index) => (
                <TightStack key={`${index}:${observation.source}`}>
                  <Text weight="semibold">{observation.label}</Text>
                  <Text as="p">{observation.detail}</Text>
                  <Text type="supporting" color="secondary">{observation.source}</Text>
                </TightStack>
              ))}
            </ContentStack>
          </PeekBlock>
          {needsFix && (
            <PeekBlock title={t("providers.emailDomains.howToFix")}>
              <Text>{result.howToFix}</Text>
            </PeekBlock>
          )}
        </>
      )}
    </InfoDrawer>
  );
}
