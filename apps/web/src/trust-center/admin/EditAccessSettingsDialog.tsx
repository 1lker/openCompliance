import { formatCount } from "../../ui/format";
import { useTranslation } from "react-i18next";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { PUBLIC_MAIL_DOMAINS } from "../../shared/publicMailDomains";
import { ToggleCard } from "../../ui/layout/SettingRow";
import { FormDialog } from "../../ui/overlay/Dialogs";
import { SavedChangesNotice } from "../../ui/forms/SavedChangesNotice";
import { useOpenedSettings, type SaveOverRead } from "./useOpenedSettings";
import {
  TRUST_CENTER_ACCESS_DAYS_MAX,
  TRUST_CENTER_NDA_MAX_CHARS,
  type TrustCenterOverview,
} from "../types";

export interface EditAccessSettingsInput {
  ndaText: string | null;
  accessDays: number;
  autoApproveDomains: string[];
  ndaExempt: string[];
  blockedSenders: string[];
}

/** The form's values as text; an agreement that is not required is empty. */
type FormState = { ndaText: string; accessDays: string; autoApproveDomains: string; ndaExempt: string; blockedSenders: string };

/** How long an approval lasts where the workspace has not chosen it. */
const DEFAULT_ACCESS_DAYS = 30;

function formState({ settings }: TrustCenterOverview): FormState {
  return {
    ndaText: settings.ndaText ?? "",
    accessDays: String(settings.accessDays ?? DEFAULT_ACCESS_DAYS),
    autoApproveDomains: settings.autoApproveDomains.join("\n"),
    ndaExempt: settings.ndaExempt.join("\n"),
    blockedSenders: settings.blockedSenders.join("\n"),
  };
}

// The last label must not be all digits. Checking that with a lookahead keeps the match linear; the
// earlier `[a-z0-9-]*[a-z-][a-z0-9-]*` backtracked quadratically on a long pasted entry.
const EMAIL = /^[^\s@]+@([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+(?![0-9]+$)[a-z0-9-]+$/;

/** Addresses and work domains typed one per line or separated by commas, lowercased, each once. */
export function parseExempt(value: string): { entries: string[]; invalid: string[] } {
  const entries = value
    .split(/[\s,]+/)
    .map((entry) => entry.trim().toLowerCase())
    .map((entry) => (entry.startsWith("@") ? entry.slice(1) : entry))
    .filter(Boolean);
  const unique = [...new Set(entries)];
  const valid = (entry: string) => (entry.includes("@") ? EMAIL.test(entry) : DOMAIN.test(entry));
  return { entries: unique.filter(valid), invalid: unique.filter((entry) => !valid(entry)) };
}

const DOMAIN = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+(?![0-9]+$)[a-z0-9-]+$/;

/** Domains typed one per line or separated by commas, lowercased, each once. */
export function parseDomains(value: string): { domains: string[]; invalid: string[] } {
  const entries = value
    .split(/[\s,]+/)
    .map((entry) => entry.trim().replace(/^@/, "").toLowerCase())
    .filter(Boolean);
  const unique = [...new Set(entries)];
  return {
    domains: unique.filter((entry) => DOMAIN.test(entry)),
    invalid: unique.filter((entry) => !DOMAIN.test(entry)),
  };
}

/**
 * DESIGN.md §1.6 FormDialog: the confidentiality agreement visitors accept before opening
 * documents shared on request, and how long an approval lasts by default.
 */
export default function EditAccessSettingsDialog({
  overview,
  emailAvailable,
  busy,
  error,
  onClose,
  onSubmit,
}: {
  /** The Trust Center as it was when the form opened. */
  overview: TrustCenterOverview;
  emailAvailable: boolean;
  busy: boolean;
  error: string;
  onClose: () => void;
  onSubmit: SaveOverRead<EditAccessSettingsInput>;
}) {
  const { t } = useTranslation("trust-center");
  const [initial] = useState(() => formState(overview));
  const [required, setRequired] = useState(Boolean(initial.ndaText));
  const [ndaText, setNdaText] = useState(initial.ndaText);
  const [days, setDays] = useState(initial.accessDays);
  const [domains, setDomains] = useState(initial.autoApproveDomains);
  const [exempt, setExempt] = useState(initial.ndaExempt);
  const [blocked, setBlocked] = useState(initial.blockedSenders);
  const [problems, setProblems] = useState<{ ndaText?: string; days?: string; domains?: string; exempt?: string; blocked?: string }>({});
  const form = useOpenedSettings<FormState>(overview, {
    values: formState,
    fields: () => [
      { key: "ndaText", label: t("access.nda"), show: (values) => values.ndaText || t("access.unset") },
      { key: "ndaExempt", label: t("access.exempt"), show: (values) => values.ndaExempt || t("access.everyone") },
      { key: "accessDays", label: t("access.duration"), show: (values) => values.accessDays },
      { key: "autoApproveDomains", label: t("access.auto"), show: (values) => values.autoApproveDomains || t("access.all") },
      { key: "blockedSenders", label: t("access.blocked"), show: (values) => values.blockedSenders || t("access.noneBlocked") },
    ],
    apply: (merged) => {
      setRequired(Boolean(merged.ndaText));
      if (merged.ndaText) setNdaText(merged.ndaText);
      setExempt(merged.ndaExempt);
      setDays(merged.accessDays);
      setDomains(merged.autoApproveDomains);
      setBlocked(merged.blockedSenders);
    },
  });

  function submit() {
    if (busy) return;
    const value = Number(days.trim());
    const parsed = parseDomains(domains);
    // A public mail service that was saved before keeps working; the page marks it. A new one is refused.
    const publicDomains = parsed.domains.filter((domain) =>
      PUBLIC_MAIL_DOMAINS.has(domain) && !form.read.settings.autoApproveDomains.includes(domain));
    const parsedExempt = required ? parseExempt(exempt) : { entries: form.read.settings.ndaExempt, invalid: [] };
    const parsedBlocked = parseExempt(blocked);
    const next = {
      ...(parsedBlocked.invalid.length > 0
        ? { blocked: t("access.invalidExempt", { invalid: parsedBlocked.invalid.join(", ") }) }
        : {}),
      ...(parsedExempt.invalid.length > 0
        ? { exempt: t("access.invalidExempt", { invalid: parsedExempt.invalid.join(", ") }) }
        : {}),
      ...(parsed.invalid.length > 0
        ? { domains: t("access.invalidDomains", { invalid: parsed.invalid.join(", ") }) }
        : publicDomains.length > 0
        ? { domains: t("access.publicDomains", { domains: publicDomains.join(", ") }) }
        : {}),
      ...(required && !ndaText.trim()
        ? { ndaText: t("access.required") }
        : required && [...ndaText.trim()].length > TRUST_CENTER_NDA_MAX_CHARS
        ? { ndaText: t("validation.max", { max: formatCount(TRUST_CENTER_NDA_MAX_CHARS) }) }
        : {}),
      ...(!Number.isInteger(value) || value < 1 || value > TRUST_CENTER_ACCESS_DAYS_MAX
        ? { days: t("access.daysError", { max: formatCount(TRUST_CENTER_ACCESS_DAYS_MAX) }) }
        : {}),
    };
    setProblems(next);
    form.clearChanges();
    if (next.ndaText || next.days || next.domains || next.exempt || next.blocked) return;
    const input: EditAccessSettingsInput = {
      ndaText: required ? ndaText.trim() : null,
      accessDays: value,
      autoApproveDomains: parsed.domains,
      ndaExempt: parsedExempt.entries,
      blockedSenders: parsedBlocked.entries,
    };
    void form.save(
      {
        ndaText: input.ndaText ?? "",
        accessDays: String(value),
        autoApproveDomains: input.autoApproveDomains.join("\n"),
        ndaExempt: input.ndaExempt.join("\n"),
        blockedSenders: input.blockedSenders.join("\n"),
      },
      input,
      onSubmit,
    );
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      isOpen
      title={t("access.edit")}
      subtitle={t("access.terms")}
      submitLabel={t("save")}
      isSubmitting={busy}
      error={error || form.error || undefined}
      onClose={onClose}
      onSubmit={submit}
    >
      {form.changes.length > 0 && <SavedChangesNotice changes={form.changes} />}
      <ToggleCard title={t("access.require")} checked={required} disabled={busy} onChange={setRequired}
        description={t("access.before")} />
      {required && <>
        <TextArea
          label={t("access.nda")}
          value={ndaText}
          rows={8}
          maxLength={TRUST_CENTER_NDA_MAX_CHARS}
          isRequired
          isDisabled={busy}
          onChange={(value) => {
            setNdaText(value);
            if (problems.ndaText) setProblems((current) => ({ ...current, ndaText: undefined }));
          }}
          status={problems.ndaText ? { type: "error", message: problems.ndaText } : undefined}
        />
        <TextArea
          label={t("access.exempt")}
          labelTooltip={t("access.exemptHint")}
          value={exempt}
          rows={3}
          isOptional
          isDisabled={busy}
          onChange={(value) => {
            setExempt(value);
            if (problems.exempt) setProblems((current) => ({ ...current, exempt: undefined }));
          }}
          status={problems.exempt ? { type: "error", message: problems.exempt } : undefined}
        />
      </>}
      <TextInput
        label={t("access.duration")}
        labelTooltip={t("access.default")}
        inputMode="numeric"
        value={days}
        isDisabled={busy}
        onChange={(value) => {
          setDays(value);
          if (problems.days) setProblems((current) => ({ ...current, days: undefined }));
        }}
        status={problems.days ? { type: "error", message: problems.days } : undefined}
      />
      <TextArea
        label={t("access.auto")}
        description={emailAvailable
          ? t("access.domains")
          : t("access.noMail")}
        value={domains}
        rows={3}
        isOptional
        isDisabled={busy}
        onChange={(value) => {
          setDomains(value);
          if (problems.domains) setProblems((current) => ({ ...current, domains: undefined }));
        }}
        status={problems.domains ? { type: "error", message: problems.domains } : undefined}
      />
      <TextArea
        label={t("access.blocked")}
        labelTooltip={t("access.blockedHint")}
        value={blocked}
        rows={3}
        isOptional
        isDisabled={busy}
        onChange={(value) => {
          setBlocked(value);
          if (problems.blocked) setProblems((current) => ({ ...current, blocked: undefined }));
        }}
        status={problems.blocked ? { type: "error", message: problems.blocked } : undefined}
      />
    </FormDialog>
  );
}
