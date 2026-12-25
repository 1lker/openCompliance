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

/**
 * A test's owner on its page: the member who answers for its failures. The owner of the test's main control owns it
 * until an operator chooses someone else; the line under the owner says which, and a chosen owner can be handed back
 * to the control's owner.
 */
export function TestOwnerFact({
  access,
  ruleId,
  owner,
  hasControls = false,
  onChanged,
  onReload,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  ruleId: string;
  owner: TestOwner | null;
  /** The page lists controls the test checks, though none of them gives it an owner. */
  hasControls?: boolean;
  onChanged: (owner: TestOwner | null) => void;
  onReload: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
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
    <Text type="supporting" color="secondary">
      <Trans ns="security-operations" i18nKey="tests.controlOwner" components={{
        control: <TextLink href={controlHref(control.controlId)}>{control.title}</TextLink>,
      }} />
    </Text>
  ) : owner?.source === "chosen" && owner.chosenBy ? (
    <Text type="supporting" color="secondary">{t("tests.chosenBy", { name: personName(owner.chosenBy) })}</Text>
  ) : !owner && !hasControls ? (
    <Text type="supporting" color="secondary">{t("tests.noControls")}</Text>
  ) : null;

  return (
    <TightStack>
      <OwnerField
        access={access}
        owner={owner?.person ?? null}
        eligible={TASK_OWNER}
        canChange={canChange}
        onSave={async (memberId) => {
          onChanged(await changeTestOwner(access, ruleId, memberId));
        }}
        onReload={onReload}
        onAuthFailure={onAccessChange}
      />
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
