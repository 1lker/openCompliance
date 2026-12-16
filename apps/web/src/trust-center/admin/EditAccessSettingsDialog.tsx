import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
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
    const parsedExempt = required ? parseExempt(exempt) : { entries: settings.ndaExempt, invalid: [] };
    const next = {
      ...(parsedExempt.invalid.length > 0
        ? { exempt: `Enter addresses or whole domains, like legal@example.com or example.com. Check ${parsedExempt.invalid.join(", ")}.` }
        : {}),
      ...(parsed.invalid.length > 0
        ? { domains: `Enter whole domains, like example.com. Check ${parsed.invalid.join(", ")}.` }
        : {}),
      ...(required && !ndaText.trim()
        ? { ndaText: "Enter the agreement visitors must accept." }
        : required && [...ndaText.trim()].length > TRUST_CENTER_NDA_MAX_CHARS
        ? { ndaText: `Enter up to ${TRUST_CENTER_NDA_MAX_CHARS.toLocaleString("en")} characters.` }
        : {}),
      ...(!Number.isInteger(value) || value < 1 || value > TRUST_CENTER_ACCESS_DAYS_MAX
        ? { days: `Enter a whole number of days from 1 to ${TRUST_CENTER_ACCESS_DAYS_MAX}.` }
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
      isOpen
      title="Edit access to private documents"
      subtitle="Applies to new approvals. Approved links keep the terms they were approved with."
      submitLabel="Save changes"
      isSubmitting={busy}
      error={error || undefined}
      onClose={onClose}
      onSubmit={submit}
    >
      <ToggleCard title="Require an NDA" checked={required} disabled={busy} onChange={setRequired}
        description="Visitors must accept the agreement before downloading private documents." />
      {required && <>
        <TextArea
          label="Confidentiality agreement"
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
          label="Skip the agreement for"
          description="Addresses or work domains that open documents without accepting it, such as your auditor. One per line."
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
        label="Days a link stays open"
        description="The default when you approve a request."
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
        label="Approve on arrival"
        description={emailAvailable
          ? "Requests from addresses at these work domains are approved at once and the link is emailed. One domain per line."
          : "Requests from these work domains are approved at once once this server can send email. Until then they wait for you. One domain per line."}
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
