import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { ContentStack, MachineText, TightStack } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { CountedResult, useCountedRow } from "../connectors/countedRows";
import { domainResultRow } from "./domainResultRow";
import type { EmailDomainResult } from "./transport";
import { testTitle } from "../i18n/testTitles";

/** True when an observation detail is a raw DNS record value rather than plain-English prose. */
function isDnsRecordValue(detail: string): boolean {
  const trimmed = detail.trim();
  return /^(?:v=(?:spf1|DMARC1|DKIM1|STSv1|TLSRPTv1)\b|k=rsa\b|p=[A-Za-z0-9+/=]|[\w-]+=[A-Za-z0-9+/=.-]+;)/i.test(trimmed);
}

/** One result with the records it was decided from, as read, and how to fix it when failing. */
export default function ResultDrawer({ domain, result, exampleNoteShownInList, onClose }: {
  domain: string | undefined;
  result: EmailDomainResult | undefined;
  exampleNoteShownInList: boolean;
  onClose: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const judge = useCountedRow();
  const needsFix = result?.outcome === "failed" || result?.outcome === "insufficient_evidence";
  return (
    <InfoDrawer isOpen={result !== undefined} title={result ? testTitle(result.title) : ""} subtitle={domain} onClose={onClose}>
      {result && (
        <>
          <PeekBlock title={t("providers.common.result")}>
            <Text color="secondary">{result.statement}</Text>
            <TightStack>
              <CountedResult row={judge(domainResultRow(domain ?? "", result))} />
              {!exampleNoteShownInList && <Text>{result.description}</Text>}
              <Text type="supporting" color="secondary">{t("providers.common.checked")} <DateText value={result.checkedAt} withTime /></Text>
            </TightStack>
            {result.outcome === "insufficient_evidence" && (
              <Text as="p" color="secondary">
                {t("providers.emailDomains.thisIsNotAPassALookupFailed")}
              </Text>
            )}
          </PeekBlock>
          <PeekBlock title={t("providers.emailDomains.recordsAsRead")}>
            <ContentStack>
              {result.observations.map((observation, index) => (
                <TightStack key={`${index}:${observation.source}`}>
                  <Text weight="semibold">{observation.label}</Text>
                  {isDnsRecordValue(observation.detail) ? (
                    <MachineText as="p">{observation.detail}</MachineText>
                  ) : (
                    <Text as="p">{observation.detail}</Text>
                  )}
                  <Text type="supporting" color="secondary">{observation.source}</Text>
                  <Text type="supporting" color="secondary" hasTabularNumbers>
                    <DateText value={observation.observedAt} withTime />
                  </Text>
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
