import { Button } from "@astryxdesign/core/Button";
import { frameworkName, frameworkPickerPacks, familyPart } from "../framework-packs/frameworkFamilies";
import { FieldStatus } from "@astryxdesign/core/FieldStatus";
import { Heading } from "@astryxdesign/core/Heading";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMemo, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { packKey, type PackSummary } from "../framework-packs/transport";
import { ScopeEntryPicker, type ScopeSelectionItem } from "../program-scope/ScopeEntryPicker";
import { TITLE_MAX } from "../shared/limits";
import { ContentStack, RowWithAction, TightStack } from "../ui/layout";
import {
  ASSURANCE_TYPES, inScopeText, type AssuranceType, type EngagementScopeEntry,
} from "./assurance";
import type { EngagementPeriod } from "./queries";
import { MAX_ENGAGEMENT_SELECTIONS } from "./types";
import type { RegisterChoices, useAssuranceChoices } from "./useAssuranceChoices";

/**
 * The picker's value for a stored pack. A framework shipped in parts is offered once, as its required part, so an
 * engagement that names another part of it shows that one option chosen.
 */
function pickerPackValue(packs: readonly PackSummary[], stored: string | undefined) {
  const pack = stored ? packs.find((candidate) => packKey(candidate) === stored) : undefined;
  const found = pack ? familyPart(pack) : undefined;
  if (!pack || !found) return stored;
  const picked = frameworkPickerPacks(packs).find((candidate) => familyPart(candidate)?.family.id === found.family.id);
  return picked ? packKey(picked) : stored;
}

export type AssuranceInput = {
  type?: AssuranceType;
  firm: string;
  pack?: string;
  scopeEntries: ScopeSelectionItem[];
};

/** A register that could not be read leaves the engagement creatable without it. */
function registerDescription(choices: RegisterChoices<unknown>, ready: string) {
  return choices.status === "error" ? "This list could not be loaded. You can create the engagement without it." : ready;
}

/** Whether a register's picker takes input: loaded, with at least one record. */
function usable(choices: RegisterChoices<unknown>) {
  return choices.status === "ready" && choices.items.length > 0;
}

/**
 * What the engagement assures: its type, then the dates the type takes, auditor firm, framework
 * pack and program scope.
 */
export function EngagementAssuranceFields({
  access,
  value,
  onChange,
  choices,
  period,
  effectiveCount,
  disabled,
  refusedScopeEntries,
  onScopeAccessError,
  dates,
}: {
  access: WorkspaceAccess;
  value: AssuranceInput;
  onChange: (next: AssuranceInput) => void;
  choices: ReturnType<typeof useAssuranceChoices>;
  period: EngagementPeriod | undefined;
  /** Shared engagement selection count across all evidence kinds and scope entries. */
  effectiveCount: number;
  disabled: boolean;
  /** Scope entries the server refused on submit: not in scope on any of the dates, with the days they are. */
  refusedScopeEntries: readonly EngagementScopeEntry[];
  onScopeAccessError: (failure: unknown) => void;
  /** The as-of date or period fields, shown right after the type that decides them. */
  dates: ReactNode;
}) {
  const [scopeOpen, setScopeOpen] = useState(false);
  const { packs } = choices;
  const firm = value.firm.trim();
  const refusedScope = refusedScopeEntries
    .map((entry) => `${entry.name} (in scope ${inScopeText(entry) ?? "on no day"})`)
    .join("; ");
  const refusedScopeMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const entry of refusedScopeEntries) {
      const datesText = inScopeText(entry);
      map.set(entry.id, datesText ? `In scope ${datesText}` : "Not in scope on any day");
    }
    return map;
  }, [refusedScopeEntries]);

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
      />
      {dates}
      <TextInput
        label="Auditor firm"
        value={value.firm}
        onChange={(nextFirm) => onChange({ ...value, firm: nextFirm })}
        isOptional
        isDisabled={disabled}
        status={firm.length > TITLE_MAX
          ? { type: "error", message: `Use at most ${TITLE_MAX} characters.` }
          : undefined}
      />
      <Selector
        label="Framework pack"
        description={registerDescription(packs, "Packs this workspace imported or activated.")}
        placeholder={packs.items.length > 0 ? "Choose a pack and edition" : "No framework packs recorded yet"}
        options={frameworkPickerPacks(packs.items).map((pack) => ({ value: packKey(pack), label: frameworkName(pack), description: `Edition ${pack.edition}` }))}
        value={pickerPackValue(packs.items, value.pack)}
        onChange={(pack) => onChange({ ...value, pack: pack ?? undefined })}
        isOptional
        isDisabled={disabled || !usable(packs)}
      />
      <ContentStack as="section" aria-labelledby="engagement-scope-heading">
        <RowWithAction
          summary={(
            <TightStack>
              <Heading id="engagement-scope-heading" level={3} accessibilityLevel={2}>Program scope</Heading>
              <Text color="secondary">
                Systems, entities and environments this audit covers.
                {value.scopeEntries.length > 0 ? ` ${value.scopeEntries.length} selected.` : ""}
              </Text>
            </TightStack>
          )}
          action={(
            <Button
              type="button"
              label={scopeOpen ? "Hide scope choices" : "Choose scope entries"}
              variant="secondary"
              aria-expanded={scopeOpen}
              aria-controls={scopeOpen ? "engagement-scope-choices" : undefined}
              isDisabled={disabled}
              onClick={() => setScopeOpen((open) => !open)}
            />
          )}
        />
        {refusedScope && (
          <FieldStatus type="error" variant="detached" message={`Not in scope on these dates: ${refusedScope}.`} />
        )}
        {scopeOpen && (
          <ContentStack id="engagement-scope-choices">
            <ScopeEntryPicker
              access={access}
              mode="engagement"
              selected={value.scopeEntries}
              onChange={(scopeEntries) => onChange({ ...value, scopeEntries })}
              limit={MAX_ENGAGEMENT_SELECTIONS}
              count={effectiveCount}
              period={period}
              refusedIds={refusedScopeMap}
              trayPlacement="none"
              disabled={disabled}
              onAccessError={onScopeAccessError}
            />
          </ContentStack>
        )}
      </ContentStack>
    </>
  );
}
