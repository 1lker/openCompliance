import { Button } from "@astryxdesign/core/Button";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector, SelectorOption } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { packKey } from "../framework-packs/transport";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { neverInScopeRetiredOn, scopeDatesText } from "../program-scope/ScopeStatus";
import {
  ASSURANCE_TYPES, inScopeText, isPointInTime, MAX_FIRM_CHARS, type AssuranceType, type EngagementScopeEntry,
} from "./assurance";
import type { RegisterChoices, useAssuranceChoices } from "./useAssuranceChoices";

export type AssuranceInput = {
  type?: AssuranceType;
  firm: string;
  pack?: string;
  scopeIds: string[];
  policyIds: string[];
};

/** How policies are pinned for the chosen type, while the engagement is open and once it closes. */
function policiesDescription(type: AssuranceType | undefined) {
  if (type === undefined) return "Each policy is pinned to the versions in force on the engagement's dates.";
  return isPointInTime(type)
    ? "Each policy is pinned to the version in force on the as-of date. Until the engagement closes, a version published later for that date replaces it."
    : "Each policy is pinned to every version in force during the period. Until the engagement closes, versions published later for the period are added.";
}

/** A register that could not be read leaves the engagement creatable without it. */
function registerDescription(choices: RegisterChoices<unknown>, ready: string) {
  return choices.status === "error" ? "This list could not be loaded. You can create the engagement without it." : ready;
}

/** `In scope <dates>` of the register's latest period; a period that held no day says `0 days in scope` on its own. */
function scopeOptionDescription({ inScopeFrom, retiredOn }: { inScopeFrom: string; retiredOn: string | null }) {
  const dates = scopeDatesText(inScopeFrom, retiredOn);
  return neverInScopeRetiredOn(inScopeFrom, retiredOn) ? dates : `In scope ${dates}`;
}

/** Whether a register's picker takes input: loaded, with at least one record. */
function usable(choices: RegisterChoices<unknown>) {
  return choices.status === "ready" && choices.items.length > 0;
}

/**
 * What the engagement assures: its type, then the dates the type takes, auditor firm, framework
 * pack, program scope and policies.
 */
export function EngagementAssuranceFields({
  value, onChange, choices, disabled, atLimit, refusedPolicyIds, refusedScopeEntries, dates,
}: {
  value: AssuranceInput;
  onChange: (next: AssuranceInput) => void;
  choices: ReturnType<typeof useAssuranceChoices>;
  disabled: boolean;
  atLimit: boolean;
  /** Policies the server refused on submit: none of their versions was in force on the dates. */
  refusedPolicyIds: readonly string[];
  /** Scope entries the server refused on submit: not in scope on any of the dates, with the days they are. */
  refusedScopeEntries: readonly EngagementScopeEntry[];
  /** The as-of date or period fields, shown right after the type that decides them. */
  dates: ReactNode;
}) {
  const narrow = useIsNarrow();
  const { packs, scopeEntries, policies } = choices;
  const refusedTitles = policies.items
    .filter((policy) => refusedPolicyIds.includes(policy.id))
    .map((policy) => policy.title);
  const firm = value.firm.trim();
  const refusedScope = refusedScopeEntries
    .map((entry) => `${entry.name} (in scope ${inScopeText(entry) ?? "on no day"})`)
    .join("; ");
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
      {dates}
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
        description={registerDescription(packs, "Packs this workspace imported or activated.")}
        placeholder={packs.items.length > 0 ? "Choose a pack and edition" : "No framework packs recorded yet"}
        options={packs.items.map((pack) => ({ value: packKey(pack), label: pack.name, description: `Edition ${pack.edition}` }))}
        value={value.pack}
        onChange={(pack) => onChange({ ...value, pack: pack ?? undefined })}
        isOptional
        isDisabled={disabled || !usable(packs)}
        width="100%"
      />
      <MultiSelector
        label="Program scope"
        description={registerDescription(scopeEntries, "Systems, entities and environments this audit covers.")}
        placeholder={scopeEntries.items.length > 0 ? "Choose scope entries" : "No program scope entries yet"}
        options={scopeEntries.items.map((entry) => ({
          value: entry.id, label: entry.name, description: scopeOptionDescription(entry),
        }))}
        renderOption={(option) => <SelectorOption label={option.label ?? option.value} description={option.description} />}
        value={value.scopeIds}
        onChange={(scopeIds) => onChange({ ...value, scopeIds })}
        isOptional
        isDisabled={disabled || !usable(scopeEntries)}
        status={refusedScope ? { type: "error", message: `Not in scope on these dates: ${refusedScope}.` } : undefined}
        width="100%"
      />
      {scopeEntries.loadMore && (
        <VStack hAlign={narrow ? "stretch" : "start"}>
          <Button label="Load more scope entries" variant="secondary" size="sm"
            width={narrow ? "100%" : undefined} isDisabled={disabled} onClick={scopeEntries.loadMore} />
        </VStack>
      )}
      <MultiSelector
        label="Policies"
        description={registerDescription(policies, policiesDescription(value.type))}
        placeholder={policies.items.length > 0 ? "Choose policies" : "No published policies yet"}
        options={policies.items.map((policy) => ({ value: policy.id, label: policy.title }))}
        value={value.policyIds}
        onChange={(policyIds) => onChange({
          ...value,
          policyIds: atLimit && policyIds.length > value.policyIds.length ? value.policyIds : policyIds,
        })}
        isOptional
        isDisabled={disabled || !usable(policies)}
        status={refusedTitles.length > 0
          ? { type: "error", message: `No version in force on these dates: ${refusedTitles.join(", ")}.` }
          : undefined}
        width="100%"
      />
      {policies.loadMore && (
        <VStack hAlign={narrow ? "stretch" : "start"}>
          <Button label="Load more policies" variant="secondary" size="sm"
            width={narrow ? "100%" : undefined} isDisabled={disabled} onClick={policies.loadMore} />
        </VStack>
      )}
    </>
  );
}
