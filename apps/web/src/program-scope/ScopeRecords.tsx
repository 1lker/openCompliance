import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { CheckTimestamp } from "../WorkspaceOverview";
import MemberName from "../identifiers/MemberName";

export function ScopeRecordTime({ member, timestamp, label }: { member: string; timestamp: string; label: string }) {
  return <Text type="supporting">{label} <MemberName memberId={member} /> on <CheckTimestamp value={timestamp} compact /></Text>;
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
