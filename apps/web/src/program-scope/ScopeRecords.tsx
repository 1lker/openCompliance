import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { personName, personStatus, type PersonRecord, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { CheckTimestamp } from "../WorkspaceOverview";

/**
 * "<name>", "<name> (left the workspace)" or "<name> (no longer an operator)" inside a sentence,
 * by the rule of `personStatus`; "Unknown member" when the server sent no person, only a member ID.
 */
export function personInSentence(member: PersonRecord | string, operator?: boolean): string {
  if (typeof member === "string") return UNKNOWN_MEMBER_LABEL;
  const status = personStatus(member, operator);
  return status ? `${personName(member)} (${status.toLowerCase()})` : personName(member);
}

/** Who recorded something and when, by name. */
export function ScopeRecordTime({ member, timestamp, label }: {
  member: PersonRecord | string; timestamp: string; label: string;
}) {
  return (
    <Text type="supporting">
      {label} <bdi>{personInSentence(member)}</bdi> on <CheckTimestamp value={timestamp} />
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
