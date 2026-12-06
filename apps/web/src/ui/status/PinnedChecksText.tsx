import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { CheckResultBadge } from "./CheckResultBadge";
import { StatusMark } from "./StatusMark";

/**
 * The checks pinned to a control, by their worst outcome: a badge with how many failed or lacked evidence, or a
 * finished outcome with how many passed. A control with no pinned check shows nothing.
 */
export function PinnedChecksText({ passed, failed, insufficientEvidence }: {
  passed: number;
  failed: number;
  insufficientEvidence: number;
}) {
  const pinned = passed + failed + insufficientEvidence;
  if (pinned === 0) return null;
  const of = (count: number) => `${count} of ${pinned} ${pinned === 1 ? "check" : "checks"}`;
  if (failed > 0 || insufficientEvidence > 0) {
    return (
      <HStack as="span" gap={1.5} vAlign="center">
        <CheckResultBadge result={failed > 0 ? "failed" : "insufficient_evidence"} />
        <Text type="supporting" color="secondary" hasTabularNumbers>{of(failed > 0 ? failed : insufficientEvidence)}</Text>
      </HStack>
    );
  }
  return <StatusMark form="done" label="Checks passed" detail={`${passed} of ${pinned}`} />;
}
