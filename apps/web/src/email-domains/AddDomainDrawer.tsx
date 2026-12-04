import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useState } from "react";
import { FormDrawer } from "../ui/overlay/FormDrawer";

const DOMAIN = /^(?=.{3,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/;
const SELECTOR = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
const DOMAIN_RULE = "Enter a domain such as example.com, without a scheme or a path.";
const SELECTOR_RULE = "One per line or separated by commas, such as google or selector1. DNS cannot list them, so enter the ones the domain signs with.";

export function parseDomain(text: string): string | null {
  const name = text.trim().replace(/\.$/, "").toLowerCase();
  return DOMAIN.test(name) ? name : null;
}

export function parseSelectors(text: string): string[] | null {
  const items = text.split(/[\n,]/).map((item) => item.trim().toLowerCase()).filter(Boolean);
  if (items.some((item) => !SELECTOR.test(item))) return null;
  return [...new Set(items)];
}

/** The form that lists a domain: its name, whether it sends mail, and the DKIM selectors it signs with. */
export default function AddDomainDrawer({ isOpen, busy, error, onSave, onClose }: {
  isOpen: boolean;
  busy: boolean;
  error: string;
  onSave: (domain: { name: string; sendsMail: boolean; selectors: string[] }) => void;
  onClose: () => void;
}) {
  const [name, setName] = useState("");
  const [parked, setParked] = useState(false);
  const [selectors, setSelectors] = useState("");

  useEffect(() => {
    if (!isOpen) return;
    setName("");
    setParked(false);
    setSelectors("");
  }, [isOpen]);

  const domain = parseDomain(name);
  const listed = parseSelectors(selectors);
  const reason = domain === null ? DOMAIN_RULE : listed === null ? SELECTOR_RULE : undefined;

  function submit() {
    if (domain !== null && listed !== null && !busy) onSave({ name: domain, sendsMail: !parked, selectors: parked ? [] : listed });
  }

  return (
    <FormDrawer isOpen={isOpen} title="Add domain" subtitle="Open Compliance reads the domain's public DNS records. No credentials are needed."
      onClose={onClose} onSubmit={submit} submitLabel="Add domain" isSubmitting={busy}
      isDirty={name !== "" || selectors !== "" || parked} disabledReason={reason} error={error || undefined}>
      <TextInput label="Domain" description={DOMAIN_RULE} value={name} onChange={setName} isDisabled={busy}
        width="100%" autoComplete="off" hasSpellCheck={false} />
      <CheckboxInput label="This domain never sends mail"
        description="A parked domain is checked for an SPF record that allows no sender and a DMARC policy of reject."
        value={parked} onChange={setParked} isDisabled={busy} />
      {!parked && (
        <TextArea label="DKIM selectors" isOptional description={SELECTOR_RULE} value={selectors}
          onChange={setSelectors} isDisabled={busy} width="100%" />
      )}
    </FormDrawer>
  );
}
