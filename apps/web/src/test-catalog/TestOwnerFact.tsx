import { translate } from "../i18n/securityOperations";
import { Trans, useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { controlHref } from "../controls/links";
import { isAuthError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { TightStack } from "../ui/layout";
import { FactAction } from "../ui/layout/FactAction";
import { OwnerField } from "../ui/people/OwnerField";
import { personName } from "../ui/Person";
import { reachesSection } from "../workspace-session/capabilities";
import { changeTestOwner, type TestOwner } from "./transport";
import { TextLink } from "../ui/layout/TextLink";
import { TASK_OWNER } from "../shared/ownerEligibility";

/** Whether this viewer may choose a test's owner. */
export function changesTestOwner(access: WorkspaceAccess): boolean {
  return reachesSection(access, "changeTestOwner");
}

type TestOwnerProps = {
  access: WorkspaceAccess;
  ruleId: string;
  owner: TestOwner | null;
  onChanged: (owner: TestOwner | null) => void;
  onAccessChange: (error?: ApiError) => void;
};

/**
 * A test's owner on its page: the member who answers for its failures. The owner of the test's main control owns it
 * until an operator chooses someone else; `TestOwnership` says which.
 */
export function TestOwnerFact({
  access,
  ruleId,
  owner,
  onChanged,
  onReload,
  onAccessChange,
}: TestOwnerProps & { onReload: () => void }) {
  return (
    <OwnerField
      access={access}
      owner={owner?.person ?? null}
      eligible={TASK_OWNER}
      canChange={changesTestOwner(access)}
      onSave={async (memberId) => {
        onChanged(await changeTestOwner(access, ruleId, memberId));
      }}
      onReload={onReload}
      onAuthFailure={onAccessChange}
    />
  );
}

/** Whether `TestOwnership` has something to say. `hasControls`: the page lists controls, though none gives an owner. */
export function hasTestOwnership(access: WorkspaceAccess, owner: TestOwner | null, hasControls = false): boolean {
  if (!owner) return !hasControls;
  if (owner.source === "control") return Boolean(owner.control);
  return Boolean(owner.chosenBy) || (Boolean(owner.control) && changesTestOwner(access));
}

/** Where a test's owner comes from: its control or a choice, which can be handed back to the control's owner. */
export function TestOwnership({ access, ruleId, owner, onChanged, onAccessChange }: TestOwnerProps) {
  const { t } = useTranslation("security-operations");
  const toast = useActionToast();
  const [resetting, setResetting] = useState(false);
  const canChange = changesTestOwner(access);

  async function restoreControlOwner() {
    setResetting(true);
    try {
      onChanged(await changeTestOwner(access, ruleId, null));
      toast.done(translate("tests.ownerUpdated"));
    } catch (failure: unknown) {
      if (isAuthError(failure)) onAccessChange(failure as ApiError);
      toast.failed(translate("tests.ownerError"), { retry: () => void restoreControlOwner() });
    } finally {
      setResetting(false);
    }
  }

  const control = owner?.control ?? null;
  const origin = owner?.source === "control" && control ? (
    <Text>
      <Trans ns="security-operations" i18nKey="tests.controlOwner" components={{
        control: <TextLink href={controlHref(control.controlId)}>{control.title}</TextLink>,
      }} />
    </Text>
  ) : owner?.source === "chosen" && owner.chosenBy ? (
    <Text>{t("tests.chosenBy", { name: personName(owner.chosenBy) })}</Text>
  ) : !owner ? (
    <Text>{t("tests.noControls")}</Text>
  ) : null;

  return (
    <TightStack>
      {origin}
      {canChange && owner?.source === "chosen" && control && (
        <FactAction
          label={t("tests.useControlOwner")}
          variant="ghost"
          isLoading={resetting}
          isDisabled={resetting}
          onClick={() => void restoreControlOwner()}
        />
      )}
    </TightStack>
  );
}
