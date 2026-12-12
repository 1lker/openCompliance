import type { ReactNode } from "react";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { Actions, PageFailure } from "../ui/layout";
import { personName, personStatus, type PersonRecord, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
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
    <Text type="supporting" color="secondary">
      {label} <bdi>{personInSentence(member)}</bdi> on <CheckTimestamp value={timestamp} />
    </Text>
  );
}

export function ScopePageActions({
  label, status, hasOlder, disabled, load, headingLevel, description,
}: {
  label: string;
  status: "loading" | "ready" | "error" | "unavailable";
  hasOlder: boolean;
  disabled?: boolean;
  load: () => void;
  headingLevel?: 2 | 3;
  description?: ReactNode;
}) {
  if (status === "error") {
    return (
      <PageFailure
        kind="load"
        headingLevel={headingLevel}
        title={`Could not load ${hasOlder ? "older " : ""}${label}.`}
        description={description}
        action={<Button type="button" label="Retry" variant="secondary" isDisabled={disabled} onClick={load} />}
      />
    );
  }
  if (status === "loading") return <RegionSkeleton label={`Loading ${label}`} rows={2} />;
  return hasOlder ? (
    <Actions>
      <Button type="button" label={`Load older ${label}`} variant="secondary" isDisabled={disabled} onClick={load} />
    </Actions>
  ) : null;
}
