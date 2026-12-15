import { useEffect } from "react";
import { useActionToast } from "../ui/feedback";
import { Notice } from "../ui/states";
import { onReadOnlyRefusal } from "./readOnlyRefusals";
import { useExampleRoster } from "./useExampleRoster";

/** The public example's answer to a change it refused. */
export const readOnlyMessage = "This public demo is read-only, so changes are not saved. Install Open Compliance to try them.";

/** Reports a failed role switch inside the signed-in workspace, and why the public example refused a change. */
export default function ExampleRoleNotice() {
  const { failed } = useExampleRoster(false);
  const toast = useActionToast();
  useEffect(() => onReadOnlyRefusal(() => toast.failed(readOnlyMessage)), [toast]);
  if (!failed) return null;
  return <Notice status="error" title="The role could not be switched. Try again." />;
}
