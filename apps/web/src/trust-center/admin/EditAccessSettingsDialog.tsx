import { formatCount } from "../../ui/format";
import { useTranslation } from "react-i18next";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { PUBLIC_MAIL_DOMAINS } from "../../shared/publicMailDomains";
import { ToggleCard } from "../../ui/layout/SettingRow";
import { FormDialog } from "../../ui/overlay/Dialogs";
import {
  TRUST_CENTER_ACCESS_DAYS_MAX,
  TRUST_CENTER_NDA_MAX_CHARS,
  type TrustCenterSettings,
} from "../types";

export interface EditAccessSettingsInput {
  ndaText: string | null;
  accessDays: number;
  autoApproveDomains: string[];
  ndaExempt: string[];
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
  settings,
  emailAvailable,
  busy,
  error,
  onClose,
  onSubmit,
}: {
  settings: TrustCenterSettings;
  emailAvailable: boolean;
  busy: boolean;
  error: string;
  onClose: () => void;
  onSubmit: (input: EditAccessSettingsInput) => void;
}) {
  const { t } = useTranslation("trust-center");
  const [required, setRequired] = useState(Boolean(settings.ndaText));
  const [ndaText, setNdaText] = useState(settings.ndaText ?? "");
  const [days, setDays] = useState(String(settings.accessDays ?? 30));
  const [domains, setDomains] = useState(settings.autoApproveDomains.join("\n"));
  const [exempt, setExempt] = useState(settings.ndaExempt.join("\n"));
  const [problems, setProblems] = useState<{ ndaText?: string; days?: string; domains?: string; exempt?: string }>({});

  function submit() {
    if (busy) return;
    const value = Number(days.trim());
    const parsed = parseDomains(domains);
    // A public mail service that was saved before keeps working; the page marks it. A new one is refused.
    const publicDomains = parsed.domains.filter((domain) =>
      PUBLIC_MAIL_DOMAINS.has(domain) && !settings.autoApproveDomains.includes(domain));
    const parsedExempt = required ? parseExempt(exempt) : { entries: settings.ndaExempt, invalid: [] };
    const next = {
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
    if (next.ndaText || next.days || next.domains || next.exempt) return;
    onSubmit({
      ndaText: required ? ndaText.trim() : null,
      accessDays: value,
      autoApproveDomains: parsed.domains,
      ndaExempt: parsedExempt.entries,
    });
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      isOpen
      title={t("access.edit")}
      subtitle={t("access.terms")}
      submitLabel={t("save")}
      isSubmitting={busy}
      error={error || undefined}
      onClose={onClose}
      onSubmit={submit}
    >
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
    </FormDialog>
  );
}
