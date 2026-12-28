import { formatCount } from "../../ui/format";
import { fallbackLanguage, i18n, isLanguage } from "../../i18n";
import { useTranslation } from "react-i18next";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useRef, useState } from "react";
import { ApiError } from "../../shared/apiError";
import { TEXT_MAX, TITLE_MAX } from "../../shared/limits";
import { fieldStatus, type FieldProblem } from "../../ui/feedback";
import { FormDialog } from "../../ui/overlay/Dialogs";
import { isMailbox } from "../mailbox";
import { requestTrustCenterAccess } from "./transport";
import type { PublicTrustCenterDocument } from "./types";

const translate = i18n.getFixedT(null, "trust-center");

type Field = "name" | "email" | "organisation" | "purpose" | "documents";

function problemFor(input: {
  name: string;
  email: string;
  organisation: string;
  purpose: string;
  selected: ReadonlySet<string>;
}): FieldProblem<Field> | null {
  if (!input.name.trim()) return { field: "name", message: translate("visitor.name") };
  if ([...input.name.trim()].length > TITLE_MAX) return { field: "name", message: translate("validation.max", { max: formatCount(TITLE_MAX) }) };
  if (!isMailbox(input.email.trim())) return { field: "email", message: translate("visitor.emailHint") };
  if (!input.organisation.trim()) return { field: "organisation", message: translate("visitor.companyHint") };
  if ([...input.organisation.trim()].length > TITLE_MAX) {
    return { field: "organisation", message: translate("validation.max", { max: formatCount(TITLE_MAX) }) };
  }
  if ([...input.purpose.trim()].length > TEXT_MAX) {
    return { field: "purpose", message: translate("validation.max", { max: formatCount(TEXT_MAX) }) };
  }
  if (input.selected.size === 0) return { field: "documents", message: translate("visitor.choose") };
  return null;
}

function failureMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 429) return translate("visitor.busy");
    if (error.status === 400) return translate("visitor.unavailable");
    if (error.status === 404) return translate("visitor.closed");
  }
  return translate("visitor.failed");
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
  /** `confirmByEmail`: the team sees the request only once the visitor confirms it from an email. */
  onSent: (confirmByEmail: boolean, email: string) => void;
}) {
  const { t } = useTranslation("trust-center");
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
      const confirmByEmail = await requestTrustCenterAccess(slug, {
        name: name.trim(),
        email: email.trim(),
        organisation: organisation.trim(),
        purpose: purpose.trim() || undefined,
        // The email with the link is not written in the visitor-only languages.
        language: isLanguage(i18n.language) ? i18n.language : fallbackLanguage,
        documentIds: documents.filter((doc) => selected.has(doc.id)).map((doc) => doc.id),
      });
      onSent(confirmByEmail, email.trim());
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
      title={t("visitor.request")}
      subtitle={t("visitor.review", { title: organizationTitle })}
      submitLabel={t("visitor.send")}
      isSubmitting={busy}
      error={error || undefined}
      formRef={form}
      onClose={onClose}
      onSubmit={() => void submit()}
    >
      <TextInput
        label={t("fullName")}
        value={name}
        hasAutoFocus
        autoComplete="name"
        isDisabled={busy}
        onChange={(value) => { setName(value); edited("name"); }}
        status={fieldStatus(problem, "name")}
      />
      <TextInput
        label={t("visitor.email")}
        type="email"
        value={email}
        autoComplete="email"
        isDisabled={busy}
        onChange={(value) => { setEmail(value); edited("email"); }}
        status={fieldStatus(problem, "email")}
      />
      <TextInput
        label={t("visitor.company")}
        value={organisation}
        autoComplete="organization"
        isDisabled={busy}
        onChange={(value) => { setOrganisation(value); edited("organisation"); }}
        status={fieldStatus(problem, "organisation")}
      />
      <TextArea
        label={t("visitor.purpose")}
        value={purpose}
        rows={3}
        maxLength={TEXT_MAX}
        isOptional
        isDisabled={busy}
        onChange={(value) => { setPurpose(value); edited("purpose"); }}
        status={fieldStatus(problem, "purpose")}
      />
      <CheckboxList
        label={t("tabs.documents")}
        value={documents.filter((doc) => selected.has(doc.id)).map((doc) => doc.id)}
        isDisabled={busy}
        status={fieldStatus(problem, "documents")}
        onChange={(next) => {
          setSelected(new Set(next));
          edited("documents");
        }}
      >
        {documents.map((doc) => (
          <CheckboxListItem key={doc.id} value={doc.id} label={<Text>{doc.title}</Text>} />
        ))}
      </CheckboxList>
      {ndaRequired && (
        <Text color="secondary">{t("visitor.nda")}</Text>
      )}
    </FormDialog>
  );
}
