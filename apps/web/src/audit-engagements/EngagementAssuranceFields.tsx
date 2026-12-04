import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { packKey } from "../framework-packs/transport";
import { ASSURANCE_TYPES, MAX_FIRM_CHARS, type AssuranceType } from "./assurance";
import type { useAssuranceChoices } from "./useAssuranceChoices";

export type AssuranceInput = {
  type?: AssuranceType;
  firm: string;
  pack?: string;
  scopeIds: string[];
  policyIds: string[];
};

/** What the engagement assures: its type, auditor firm, framework pack, program scope and policies. */
export function EngagementAssuranceFields({ value, onChange, choices, disabled, atLimit, refusedPolicyIds }: {
  value: AssuranceInput;
  onChange: (next: AssuranceInput) => void;
  choices: ReturnType<typeof useAssuranceChoices>;
  disabled: boolean;
  atLimit: boolean;
  /** Policies the server refused on submit: none of their versions was in force on the dates. */
  refusedPolicyIds: readonly string[];
}) {
  const refusedTitles = choices.policies
    .filter((policy) => refusedPolicyIds.includes(policy.id))
    .map((policy) => policy.title);
  const loading = choices.status === "loading";
  const unavailable = choices.status === "error"
    ? "This list could not be loaded. You can create the engagement without it."
    : undefined;
  const firm = value.firm.trim();
  return (
    <>
      <Selector
        label="Audit type"
        description="Point-in-time audits are judged at a date; the others over an operating period."
        placeholder="Choose the audit type"
        options={ASSURANCE_TYPES.map(({ value: type, label, description }) => ({ value: type, label, description }))}
        value={value.type}
        onChange={(type) => onChange({ ...value, type: (type ?? undefined) as AssuranceType | undefined })}
        isRequired
        isDisabled={disabled}
        width="100%"
      />
      <TextInput
        label="Auditor firm"
        value={value.firm}
        onChange={(firm) => onChange({ ...value, firm })}
        isOptional
        isDisabled={disabled}
        status={firm.length > MAX_FIRM_CHARS
          ? { type: "error", message: `Use at most ${MAX_FIRM_CHARS} characters.` }
          : undefined}
      />
      <Selector
        label="Framework pack"
        description={unavailable ?? "Packs this workspace imported or activated."}
        placeholder={choices.packs.length > 0 ? "Choose a pack and edition" : "No framework packs recorded yet"}
        options={choices.packs.map((pack) => ({ value: packKey(pack), label: pack.name, description: `Edition ${pack.edition}` }))}
        value={value.pack}
        onChange={(pack) => onChange({ ...value, pack: pack ?? undefined })}
        isOptional
        isDisabled={disabled || loading || choices.packs.length === 0}
        width="100%"
      />
      <MultiSelector
        label="Program scope"
        description={unavailable ?? "Systems, entities and environments this audit covers."}
        placeholder={choices.scopeEntries.length > 0 ? "Choose scope entries" : "No program scope entries yet"}
        options={choices.scopeEntries.map((entry) => ({ value: entry.id, label: entry.name }))}
        value={value.scopeIds}
        onChange={(scopeIds) => onChange({ ...value, scopeIds })}
        isOptional
        isDisabled={disabled || loading || choices.scopeEntries.length === 0}
        width="100%"
      />
      <MultiSelector
        label="Policies"
        description={unavailable
          ?? "Each policy is pinned to the version in force on the as-of date, or to every version in force during the period."}
        placeholder={choices.policies.length > 0 ? "Choose policies" : "No published policies yet"}
        options={choices.policies.map((policy) => ({ value: policy.id, label: policy.title }))}
        value={value.policyIds}
        onChange={(policyIds) => onChange({
          ...value,
          policyIds: atLimit && policyIds.length > value.policyIds.length ? value.policyIds : policyIds,
        })}
        isOptional
        isDisabled={disabled || loading || choices.policies.length === 0}
        status={refusedTitles.length > 0
          ? { type: "error", message: `No version in force on these dates: ${refusedTitles.join(", ")}.` }
          : undefined}
        width="100%"
      />
    </>
  );
}
