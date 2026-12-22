import { useTranslation } from "react-i18next";
import { useEffect } from "react";
import { useActionToast } from "../ui/feedback";
import { Notice } from "../ui/states";
import { onReadOnlyRefusal } from "./readOnlyRefusals";
import { useExampleRoster } from "./useExampleRoster";

/** Reports a failed role switch inside the signed-in workspace, and why the public example refused a change. */
export default function ExampleRoleNotice() {
  const { t } = useTranslation("shell-home");
  const { failed } = useExampleRoster(false);
  const toast = useActionToast();
  useEffect(() => onReadOnlyRefusal(() => toast.failed(t("shell.readOnly"))), [t, toast]);
  if (!failed) return null;
  return <Notice status="error" title={t("shell.failedRole")} />;
}
