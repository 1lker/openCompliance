import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import type { Control } from "../controls/transport";
import { workspaceHref } from "../routes/paths";
import { TextLink } from "../ui/layout/TextLink";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { ControlPicker } from "../ui/pickers/ControlPicker";
import type { ScopeRegisterEntry } from "./transport";

export default function LinkScopeControl({ access, entry, busy, error, onAccessError, save, close }: {
  access: WorkspaceAccess;
  entry: ScopeRegisterEntry;
  busy: boolean;
  error: string;
  onAccessError: (failure: unknown) => void;
  save: (control: Control) => void;
  close: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const [control, setControl] = useState<Control | null>(null);
  return (
    <FormDrawer
      frameless
      size="wide"
      title={t("policies-risks-checks:policies.linkControls")}
      subtitle={entry.name}
      submitLabel={t("controls-frameworks:saveScope")}
      cancelLabel={t("cancel")}
      isDirty={Boolean(control)}
      isSubmitting={busy}
      disabledReason={control ? undefined : t("recovery.picker.choose")}
      error={error || undefined}
      onSubmit={() => { if (control) save(control); }}
      onClose={close}
    >
      <ControlPicker
        access={access}
        label={t("recovery.picker.control")}
        isRequired
        isDisabled={busy}
        value={control}
        onChange={setControl}
        onAccessError={onAccessError}
      />
      <Text color="secondary">
        <TextLink href={workspaceHref("risk-register")} type="inherit">{t("policies-risks-checks:risks.risks")}</TextLink>
        {" · "}{t("policies-risks-checks:risks.linkScopeHint")}
      </Text>
    </FormDrawer>
  );
}
