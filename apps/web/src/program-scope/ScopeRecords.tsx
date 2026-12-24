import { Trans, useTranslation } from "react-i18next";
import { translate } from "../i18n/workspaceAdmin";
import type { ReactNode } from "react";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { Actions, PageFailure } from "../ui/layout";
import { memberLabel } from "../members/memberText";
import { formerOperatorLabel, inactivePersonLabel, personFact, personStatus, type PersonRecord } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckTimestamp } from "../WorkspaceOverview";

/**
 * "<name>", "<name> (left the workspace)" or "<name> (no longer an operator)" inside a sentence,
 * by the rule of `personStatus`; "Unknown member" when the server sent no person, only a member ID.
 */
export function personInSentence(member: PersonRecord | string, operator?: boolean): string {
  if (typeof member === "string") return translate("scope.unknownMember");
  const status = personStatus(member, operator);
  const name = memberLabel(member);
  if (!status) return name;
  if (status === inactivePersonLabel()) return translate("scope.former", { name });
  if (status === formerOperatorLabel()) return translate("scope.formerOperator", { name });
  return personFact(member);
}

/** Who recorded something and when, by name. */
export function ScopeRecordTime({ member, timestamp, label }: {
  member: PersonRecord | string; timestamp: string; label: string;
}) {
  const { t } = useTranslation("workspace-admin");
  return (
    <Text type="supporting" color="secondary">
      <Trans ns="workspace-admin" i18nKey="scope.recordTime" t={t} values={{ label }}
        components={{ person: <bdi>{personInSentence(member)}</bdi>, date: <CheckTimestamp value={timestamp} /> }} />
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
  const { t } = useTranslation("workspace-admin");
  if (status === "error") {
    return (
      <PageFailure
        kind="load"
        headingLevel={headingLevel}
        title={t(hasOlder ? "scope.olderPageFailed" : "scope.failed", { label })}
        description={description}
        action={<Button type="button" label={t("scope.retry")} variant="secondary" isDisabled={disabled} onClick={load} />}
      />
    );
  }
  if (status === "loading") return <RegionSkeleton label={t("scope.loading", { label })} rows={2} />;
  return hasOlder ? (
    <Actions>
      <Button type="button" label={t("scope.loadOlder", { label })} variant="secondary" isDisabled={disabled} onClick={load} />
    </Actions>
  ) : null;
}
