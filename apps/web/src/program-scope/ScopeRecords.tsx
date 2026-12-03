import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { CheckTimestamp } from "../WorkspaceOverview";

/** Who recorded something and when; `plain` shows the member ID as ordinary text instead of a code chip. */
export function ScopeRecordTime({ member, timestamp, label, compact = false, plain = false }: {
  member: string; timestamp: string; label: string; compact?: boolean; plain?: boolean;
}) {
  return (
    <Text type="supporting">
      {label} {plain ? member : <Code>{member}</Code>} on <CheckTimestamp value={timestamp} compact={compact} />
    </Text>
  );
}

export function ScopePageActions({
  label, status, hasOlder, disabled, load,
}: {
  label: string;
  status: "loading" | "ready" | "error" | "unavailable";
  hasOlder: boolean;
  disabled?: boolean;
  load: () => void;
}) {
  if (status === "error") {
    return <Banner status="error" role="alert" title={`Could not load ${hasOlder ? "older " : ""}${label}.`}
      endContent={<Button type="button" label={`Retry loading ${label}`} variant="secondary" isDisabled={disabled} onClick={load} />} />;
  }
  if (status === "loading") return <Spinner label={`Loading ${label}`} />;
  return hasOlder ? (
    <VStack hAlign="start">
      <Button type="button" label={`Load older ${label}`} variant="secondary" isDisabled={disabled} onClick={load} />
    </VStack>
  ) : null;
}
