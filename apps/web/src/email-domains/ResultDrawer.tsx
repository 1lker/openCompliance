import { Banner } from "@astryxdesign/core/Banner";
import { Code } from "@astryxdesign/core/Code";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { ContentStack, TightStack } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import type { EmailDomainResult } from "./transport";

/** One result with the records it was decided from, as read, and how to fix it. */
export default function ResultDrawer({ domain, result, onClose }: {
  domain: string | undefined;
  result: EmailDomainResult | undefined;
  onClose: () => void;
}) {
  return (
    <InfoDrawer isOpen={result !== undefined} title={result?.title ?? ""} subtitle={domain} onClose={onClose}>
      {result && (
        <>
          <ContentStack>
            <Text color="secondary">{result.statement}</Text>
            <TightStack>
              <CheckResultBadge result={result.outcome as Parameters<typeof CheckResultBadge>[0]["result"]} />
              <Text>{result.description}</Text>
              <Text type="supporting" color="secondary">Checked <DateText value={result.checkedAt} withTime /></Text>
            </TightStack>
            {result.outcome === "insufficient_evidence" && (
              <Banner status="warning" title="This is not a pass"
                description="A lookup failed or timed out, or the records could not be decided. The result stays insufficient evidence until a run reads every record it needs." />
            )}
          </ContentStack>
          <PeekBlock title="Records as read">
            <ContentStack>
              {result.observations.map((observation, index) => (
                <TightStack key={`${index}:${observation.source}`}>
                  <Text weight="semibold">{observation.label}</Text>
                  <Text><Code size="inherit">{observation.detail}</Code></Text>
                  <Text type="supporting" color="secondary">
                    {observation.source} · <DateText value={observation.observedAt} withTime />
                  </Text>
                </TightStack>
              ))}
            </ContentStack>
          </PeekBlock>
          <PeekBlock title="How to fix">
            <Text>{result.howToFix}</Text>
          </PeekBlock>
        </>
      )}
    </InfoDrawer>
  );
}
