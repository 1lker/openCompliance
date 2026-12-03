import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { INACTIVE_PERSON_LABEL, personName, type PersonRecord } from "../ui/Person";
import { CheckTimestamp } from "../WorkspaceOverview";

/** "<name> (left the workspace)" inside a sentence; a bare member ID when the server sent no name. */
export function personInSentence(member: PersonRecord | string): string {
  if (typeof member === "string") return member;
  return member.active ? personName(member) : `${personName(member)} (${INACTIVE_PERSON_LABEL.toLowerCase()})`;
}

/** Who recorded something and when, by name. */
export function ScopeRecordTime({ member, timestamp, label, compact = false }: {
  member: PersonRecord | string; timestamp: string; label: string; compact?: boolean;
}) {
  return (
    <Text type="supporting">
      {label} <bdi>{personInSentence(member)}</bdi> on <CheckTimestamp value={timestamp} compact={compact} />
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
