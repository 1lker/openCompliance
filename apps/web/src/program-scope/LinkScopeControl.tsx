import { useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import type { Control } from "../controls/transport";
import { workspaceHref } from "../routes/paths";
import { DescriptionTip } from "../ui/DescriptionTip";
import { Text } from "@astryxdesign/core/Text";
import { TextLink } from "../ui/layout/TextLink";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { ControlPicker } from "../ui/pickers/ControlPicker";
import type { ScopeRegisterEntry } from "./transport";
import { useMissingInput } from "../ui/forms/useMissingInput";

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
  const risks = t("scope.link.risks");
  const [control, setControl] = useState<Control | null>(null);
  const { showMissing, missingStatus } = useMissingInput(control ? null : ["control", t("scope.link.choose")]);
  return (
    <FormDrawer
      isFrameless
      size="wide"
      title={t("scope.link.title")}
      subtitle={entry.name}
      submitLabel={t("scope.link.submit")}
      cancelLabel={t("cancel")}
      isDirty={Boolean(control)}
      isSubmitting={busy}
      onMissing={showMissing}
      error={error || undefined}
      onSubmit={() => { if (control) save(control); }}
      onClose={close}
    >
      <ControlPicker
        access={access}
        label={t("scope.link.control")} status={missingStatus("control")}
        isRequired
        isDisabled={busy}
        value={control}
        onChange={setControl}
        onAccessError={onAccessError}
      />
      <Text as="p" color="secondary">
        <Trans ns="workspace-admin" i18nKey="scope.link.riskStep" values={{ risks }} components={{
          riskLink: <TextLink href={workspaceHref("risk-register")}>{risks}</TextLink>,
        }} />
        <DescriptionTip inline title={risks} description={t("scope.link.risksHint")} />
      </Text>
    </FormDrawer>
  );
}
