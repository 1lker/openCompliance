import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useState } from "react";
import { FormDrawer } from "../ui/overlay/FormDrawer";

/** The longest name DNS allows (RFC 1035), and what the names read for a domain add to it. */
const NAME_MAX = 253;
const DMARC_PREFIX = "_dmarc.";
const DKIM_INFIX = "._domainkey.";
const DOMAIN = /^(?=.{3,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/;
const SELECTOR = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
const ASCII = /^[\x20-\x7e]*$/;
const HOST_ONLY = /^[^\s/:?#@[\]]+$/;
const DOMAIN_RULE = `Enter a domain such as example.com, without a scheme or a path, of at most ${NAME_MAX - DMARC_PREFIX.length} characters.`;
const SELECTOR_RULE = "One per line or separated by commas, such as google or selector1. DNS cannot list them, so enter the ones the domain signs with.";

function normalized(text: string) {
  return text.trim().replace(/\.$/, "").toLowerCase();
}

export function parseDomain(text: string): string | null {
  const name = normalized(text);
  return DOMAIN.test(name) && DMARC_PREFIX.length + name.length <= NAME_MAX ? name : null;
}

/** For an international name, the xn-- form DNS reads it in, as the browser converts it; null otherwise. */
function internationalForm(name: string): string | null {
  if (!HOST_ONLY.test(name)) return null;
  try {
    return parseDomain(new URL(`http://${name}`).hostname);
  } catch {
    return null;
  }
}

/** What to enter instead of an international name, or nothing for a name in ASCII. */
function internationalHint(text: string): string | undefined {
  const name = normalized(text);
  if (ASCII.test(name)) return undefined;
  const form = internationalForm(name);
  return form === null ? "International names go in their xn-- form." : `International names go in their xn-- form: enter ${form}.`;
}

export function parseSelectors(text: string, domain: string | null): string[] | null {
  const items = text.split(/[\n,]/).map((item) => item.trim().toLowerCase()).filter(Boolean);
  const fits = (item: string) => domain === null || item.length + DKIM_INFIX.length + domain.length <= NAME_MAX;
  if (items.some((item) => !SELECTOR.test(item) || !fits(item))) return null;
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
  // A parked domain signs nothing, so the selectors field is not shown and whatever it holds is not read.
  const listed = parked ? [] : parseSelectors(selectors, domain);
  const international = internationalHint(name);
  const reason = name.trim() === ""
    ? "Enter a domain."
    : domain === null
      ? "Enter a valid domain."
      : listed === null
        ? "Enter valid DKIM selectors."
        : undefined;

  function submit() {
    if (domain !== null && listed !== null && !busy) onSave({ name: domain, sendsMail: !parked, selectors: listed });
  }

  return (
    <FormDrawer isOpen={isOpen} title="Add domain" subtitle="Open Compliance reads the domain's public DNS records. No credentials are needed."
      onClose={onClose} onSubmit={submit} submitLabel="Add domain" isSubmitting={busy}
      isDirty={name !== "" || selectors !== "" || parked} disabledReason={reason} error={error || undefined}>
      <TextInput label="Domain" description={DOMAIN_RULE} value={name} onChange={setName} isDisabled={busy}
        width="100%" autoComplete="off" hasSpellCheck={false}
        status={international ? { type: "error", message: international } : undefined} />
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
