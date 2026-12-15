import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useRef, useState } from "react";
import { ApiError } from "../../shared/apiError";
import { TEXT_MAX, TITLE_MAX } from "../../shared/limits";
import { fieldStatus, type FieldProblem } from "../../ui/feedback";
import { FormDialog } from "../../ui/overlay/Dialogs";
import { requestTrustCenterAccess } from "./transport";
import type { PublicTrustCenterDocument } from "./types";

type Field = "name" | "email" | "organisation" | "purpose" | "documents";

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+$/u;

function problemFor(input: {
  name: string;
  email: string;
  organisation: string;
  purpose: string;
  selected: ReadonlySet<string>;
}): FieldProblem<Field> | null {
  if (!input.name.trim()) return { field: "name", message: "Enter your name." };
  if ([...input.name.trim()].length > TITLE_MAX) return { field: "name", message: `Enter up to ${TITLE_MAX} characters.` };
  if (!EMAIL_PATTERN.test(input.email.trim())) return { field: "email", message: "Enter your work email, such as name@company.com." };
  if (!input.organisation.trim()) return { field: "organisation", message: "Enter your company or organization." };
  if ([...input.organisation.trim()].length > TITLE_MAX) {
    return { field: "organisation", message: `Enter up to ${TITLE_MAX} characters.` };
  }
  if ([...input.purpose.trim()].length > TEXT_MAX) {
    return { field: "purpose", message: `Enter up to ${TEXT_MAX.toLocaleString("en")} characters.` };
  }
  if (input.selected.size === 0) return { field: "documents", message: "Choose at least one document." };
  return null;
}

function failureMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 429) return "Too many requests are waiting right now. Try again later.";
    if (error.status === 400) return "A chosen document is no longer shared on request. Reload the page and try again.";
    if (error.status === 404) return "This Trust Center is no longer available.";
  }
  return "Could not send your request. Try again.";
}

/**
 * DESIGN.md §1.6 FormDialog on the public Trust Center: a visitor asks for the documents
 * shared on request. Nothing opens until the organization approves it.
 */
export function RequestAccessDialog({
  slug,
  organizationTitle,
  documents,
  initialSelection,
  ndaRequired,
  onClose,
  onSent,
}: {
  slug: string;
  organizationTitle: string;
  documents: readonly PublicTrustCenterDocument[];
  initialSelection: readonly string[];
  ndaRequired: boolean;
  onClose: () => void;
  onSent: () => void;
}) {
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [organisation, setOrganisation] = useState("");
  const [purpose, setPurpose] = useState("");
  const [selected, setSelected] = useState<ReadonlySet<string>>(() => new Set(initialSelection));
  const [problem, setProblem] = useState<FieldProblem<Field> | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const form = useRef<HTMLFormElement>(null);

  async function submit() {
    if (busy) return;
    const next = problemFor({ name, email, organisation, purpose, selected });
    setProblem(next);
    if (next) {
      requestAnimationFrame(() => form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus());
      return;
    }
    setBusy(true);
    setError("");
    try {
      await requestTrustCenterAccess(slug, {
        name: name.trim(),
        email: email.trim(),
        organisation: organisation.trim(),
        purpose: purpose.trim() || undefined,
        documentIds: documents.filter((doc) => selected.has(doc.id)).map((doc) => doc.id),
      });
      onSent();
    } catch (cause) {
      setError(failureMessage(cause));
    } finally {
      setBusy(false);
    }
  }

  function edited(field: Field) {
    if (problem?.field === field) setProblem(null);
    if (error) setError("");
  }

  return (
    <FormDialog
      isOpen
      title="Request access"
      subtitle={`${organizationTitle} reviews each request and sends you a private link.`}
      submitLabel="Send request"
      isSubmitting={busy}
      error={error || undefined}
      formRef={form}
      onClose={onClose}
      onSubmit={() => void submit()}
    >
      <TextInput
        label="Full name"
        value={name}
        hasAutoFocus
        autoComplete="name"
        isDisabled={busy}
        onChange={(value) => { setName(value); edited("name"); }}
        status={fieldStatus(problem, "name")}
      />
      <TextInput
        label="Work email"
        type="email"
        value={email}
        autoComplete="email"
        isDisabled={busy}
        onChange={(value) => { setEmail(value); edited("email"); }}
        status={fieldStatus(problem, "email")}
      />
      <TextInput
        label="Company"
        value={organisation}
        autoComplete="organization"
        isDisabled={busy}
        onChange={(value) => { setOrganisation(value); edited("organisation"); }}
        status={fieldStatus(problem, "organisation")}
      />
      <TextArea
        label="Why you need them"
        value={purpose}
        rows={3}
        maxLength={TEXT_MAX}
        isOptional
        isDisabled={busy}
        onChange={(value) => { setPurpose(value); edited("purpose"); }}
        status={fieldStatus(problem, "purpose")}
      />
      <CheckboxList
        label="Documents"
        value={documents.filter((doc) => selected.has(doc.id)).map((doc) => doc.id)}
        isDisabled={busy}
        status={fieldStatus(problem, "documents")}
        onChange={(next) => {
          setSelected(new Set(next));
          edited("documents");
        }}
      >
        {documents.map((doc) => (
          <CheckboxListItem key={doc.id} value={doc.id} label={doc.title} />
        ))}
      </CheckboxList>
      {ndaRequired && (
        <Text color="secondary">You will be asked to accept a confidentiality agreement before downloading.</Text>
      )}
    </FormDialog>
  );
}
