import { useTranslation } from "react-i18next";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { FormDialog } from "../../ui/overlay/Dialogs";
import type { CustomDomain } from "../types";

/** A host name of at least two labels, letters, digits and hyphens only. */
const HOST_NAME = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;

/** What the operator typed as a host name, or undefined when it is not one. Blank is null. */
export function parseCustomDomain(raw: string): string | null | undefined {
  const name = raw.trim().replace(/\.$/, "").toLowerCase();
  if (name === "") return null;
  return HOST_NAME.test(name) ? name : undefined;
}

/**
 * DESIGN.md §1.6 FormDialog: the organisation's own domain for the public page. A new domain gets
 * a new DNS record to publish; leaving the field blank removes the domain.
 */
export default function EditCustomDomainDialog({
  customDomain,
  busy,
  error,
  onClose,
  onSubmit,
}: {
  customDomain: CustomDomain | null;
  busy: boolean;
  error: string;
  onClose: () => void;
  onSubmit: (domain: string | null) => void;
}) {
  const { t } = useTranslation("trust-center");
  const [value, setValue] = useState(customDomain?.domain ?? "");
  const [problem, setProblem] = useState<string>();

  function submit() {
    if (busy) return;
    const domain = parseCustomDomain(value);
    if (domain === undefined) {
      setProblem(t("domain.invalid"));
      return;
    }
    onSubmit(domain);
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      isOpen
      title={customDomain ? t("domain.edit") : t("domain.add")}
      subtitle={t("domain.hint")}
      submitLabel={t("domain.save")}
      isSubmitting={busy}
      error={error || undefined}
      onClose={onClose}
      onSubmit={submit}
    >
      <TextInput
        label={t("domain.name")}
        description={t("domain.example")}
        value={value}
        isOptional
        isDisabled={busy}
        onChange={(next) => {
          setValue(next);
          if (problem) setProblem(undefined);
        }}
        status={problem ? { type: "error", message: problem } : undefined}
      />
    </FormDialog>
  );
}
