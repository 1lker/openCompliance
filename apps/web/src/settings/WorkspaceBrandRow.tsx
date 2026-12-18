import { Button } from "@astryxdesign/core/Button";
import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { publicAccentSwatch, workspaceAccents } from "../appearance";
import { ApiError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { AccentSwatch, InlineRow, SettingRow } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { saveWorkspaceBrand, workspaceBrandKeys, type WorkspaceBrand } from "./workspaceBrand";

export function WorkspaceBrandRow({ access, brand }: { access: WorkspaceAccess; brand: WorkspaceBrand }) {
  const { t } = useTranslation("workspace-admin");
  const client = useQueryClient();
  const toast = useActionToast();
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [accent, setAccent] = useState("");
  const swatch = brand.brandAccent && publicAccentSwatch(brand.brandAccent);
  const save = useMutation({
    mutationFn: () => saveWorkspaceBrand(access, name, accent),
    onSuccess: (saved) => {
      client.setQueryData(workspaceBrandKeys.read(access), saved);
      setOpen(false);
      toast.done(t("branding.saved"));
    },
  });
  const invalid = save.error instanceof ApiError && save.error.status === 400;
  const invalidName = [...name.trim()].length > 64 || /[\u0000-\u001f\u007f-\u009f]/.test(name);
  function edit() {
    save.reset();
    setName(brand.productName ?? "");
    setAccent(brand.brandAccent ?? "");
    setOpen(true);
  }
  return <>
    <SettingRow label={t("branding.title")} description={brand.productName ?? t("branding.hint")} value={
      <InlineRow justify="end">
        {swatch && <AccentSwatch color={swatch} />}
        <Button label={t("branding.edit")} variant="secondary" onClick={edit} />
      </InlineRow>
    } />
    <FormDialog isOpen={open} title={t("branding.title")} cancelLabel={t("cancel")} submitLabel={t("branding.save")}
      isSubmitting={save.isPending} isDirty={name !== (brand.productName ?? "") || accent !== (brand.brandAccent ?? "")}
      onClose={() => setOpen(false)} onSubmit={() => { if (!invalidName) save.mutate(); }}
      error={save.isError && !invalid ? t("branding.failed") : undefined}>
      <TextInput label={t("branding.name")} labelTooltip={t("branding.nameHint")} value={name}
        isOptional hasAutoFocus isDisabled={save.isPending} onChange={(value) => { save.reset(); setName(value ?? ""); }}
        status={invalidName ? { type: "error", message: t("branding.nameError") } : undefined} />
      <Selector label={t("branding.accent")} labelTooltip={t("branding.accentHint")}
        options={[{ value: "personal", label: t("branding.personal") },
          ...workspaceAccents.map((value) => ({ value, label: t(`branding.${value}`) }))]}
        value={accent || "personal"} isDisabled={save.isPending}
        onChange={(value) => { save.reset(); setAccent(value === "personal" ? "" : value ?? ""); }}
        status={invalid ? { type: "error", message: t("branding.contrast") } : undefined} />
    </FormDialog>
  </>;
}
