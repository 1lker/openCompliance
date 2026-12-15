import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { controlHref } from "../controls/links";
import { isAuthError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { TightStack } from "../ui/layout";
import { OwnerField } from "../ui/people/OwnerField";
import { personName } from "../ui/Person";
import { reachesSection } from "../workspace-session/capabilities";
import { changeTestOwner, type TestOwner } from "./transport";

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
  onChanged,
  onReload,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  ruleId: string;
  owner: TestOwner | null;
  onChanged: (owner: TestOwner | null) => void;
  onReload: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const [resetting, setResetting] = useState(false);
  const canChange = changesTestOwner(access);

  async function restoreControlOwner() {
    setResetting(true);
    try {
      onChanged(await changeTestOwner(access, ruleId, null));
      toast.done("Owner updated.");
    } catch (failure: unknown) {
      if (isAuthError(failure)) onAccessChange(failure as ApiError);
      toast.failed("The owner could not be changed.", { retry: () => void restoreControlOwner() });
    } finally {
      setResetting(false);
    }
  }

  const control = owner?.control ?? null;
  const origin = owner?.source === "control" && control ? (
    <Text type="supporting" color="secondary">
      Owner of <Link href={controlHref(control.controlId)} hasUnderline>{control.title}</Link>
    </Text>
  ) : owner?.source === "chosen" && owner.chosenBy ? (
    <Text type="supporting" color="secondary">Chosen by {personName(owner.chosenBy)}</Text>
  ) : !owner ? (
    <Text type="supporting" color="secondary">No control names this test</Text>
  ) : null;

  return (
    <TightStack>
      <OwnerField
        access={access}
        owner={owner?.person ?? null}
        canChange={canChange}
        onSave={async (memberId) => {
          onChanged(await changeTestOwner(access, ruleId, memberId));
        }}
        onReload={onReload}
        onAuthFailure={onAccessChange}
      />
      {origin}
      {canChange && owner?.source === "chosen" && control && (
        <Button
          label="Use the control's owner"
          variant="ghost"
          isLoading={resetting}
          isDisabled={resetting}
          onClick={() => void restoreControlOwner()}
        />
      )}
    </TightStack>
  );
}
