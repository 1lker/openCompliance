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
  const [value, setValue] = useState(customDomain?.domain ?? "");
  const [problem, setProblem] = useState<string>();

  function submit() {
    if (busy) return;
    const domain = parseCustomDomain(value);
    if (domain === undefined) {
      setProblem("Enter a host name, such as trust.example.com.");
      return;
    }
    onSubmit(domain);
  }

  return (
    <FormDialog
      isOpen
      title={customDomain ? "Edit custom domain" : "Add custom domain"}
      subtitle="After saving, publish the DNS records shown, then check them."
      submitLabel="Save domain"
      isSubmitting={busy}
      error={error || undefined}
      onClose={onClose}
      onSubmit={submit}
    >
      <TextInput
        label="Domain"
        description="A subdomain you control, such as trust.example.com. Leave it blank to remove it."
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
