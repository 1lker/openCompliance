import { Banner } from "@astryxdesign/core/Banner";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { DateText } from "../ui/DateText";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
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
        <VStack gap={4}>
          <Text color="secondary">{result.statement}</Text>
          <VStack gap={1}>
            <CheckResultBadge result={result.outcome as Parameters<typeof CheckResultBadge>[0]["result"]} />
            <Text>{result.description}</Text>
            <Text type="supporting" color="secondary">Checked <DateText value={result.checkedAt} withTime /></Text>
          </VStack>
          {result.outcome === "insufficient_evidence" && (
            <Banner status="warning" title="This is not a pass"
              description="A lookup failed or timed out, or the records could not be decided. The result stays insufficient evidence until a run reads every record it needs." />
          )}
          <VStack gap={2} as="section" aria-label="Records as read">
            <Heading level={3}>Records as read</Heading>
            {result.observations.map((observation) => (
              <VStack gap={0.5} key={`${observation.label}:${observation.detail}`}>
                <Text weight="semibold">{observation.label}</Text>
                <Text><Code size="inherit">{observation.detail}</Code></Text>
                <Text type="supporting" color="secondary">
                  {observation.source} · <DateText value={observation.observedAt} withTime />
                </Text>
              </VStack>
            ))}
          </VStack>
          <VStack gap={1} as="section" aria-label="How to fix">
            <Heading level={3}>How to fix</Heading>
            <Text>{result.howToFix}</Text>
          </VStack>
        </VStack>
      )}
    </InfoDrawer>
  );
}
