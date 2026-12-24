import { translate, inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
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
  assuranceTypes, inScopeText, type AssuranceType, type EngagementScopeEntry,
} from "./assurance";
import type { EngagementPeriod } from "./queries";
import { MAX_ENGAGEMENT_SELECTIONS } from "./types";
import type { RegisterChoices, useAssuranceChoices } from "./useAssuranceChoices";
import type { MissingStatus } from "../ui/forms/useMissingInput";

/**
 * The packs the picker offers and its value for a stored pack. A framework shipped in parts is offered once, as its
 * required part, so an engagement that names another part of it shows that one option chosen. An edition that a later
 * one replaced is offered only where it is the stored one.
 */
function packPicker(packs: readonly PackSummary[], stored: string | undefined) {
  const offered = frameworkPickerPacks(packs);
  const pack = stored ? packs.find((candidate) => packKey(candidate) === stored) : undefined;
  if (pack?.superseded) return { offered: [...offered, pack], value: stored };
  const found = pack ? familyPart(pack) : undefined;
  const picked = found && offered.find((candidate) => familyPart(candidate)?.family.id === found.family.id);
  return { offered, value: picked ? packKey(picked) : stored };
}

export type AssuranceInput = {
  type?: AssuranceType;
  firm: string;
  pack?: string;
  scopeEntries: ScopeSelectionItem[];
};

/** A register that could not be read leaves the engagement creatable without it. */
function registerDescription(choices: RegisterChoices<unknown>, ready: string) {
  return choices.status === "error" ? translate("thisListCouldNotBeLoadedYouCanCreate") : ready;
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
  typeStatus,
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
  /** The message under the type while the form still needs it. */
  typeStatus?: MissingStatus;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const [scopeOpen, setScopeOpen] = useState(false);
  const { packs } = choices;
  const picker = packPicker(packs.items, value.pack);
  const firm = value.firm.trim();
  const refusedScope = refusedScopeEntries
    .map((entry) => auditT("nameInScopeValue", { name: entry.name, value: inScopeText(entry) ?? translate("onNoDay") }))
    .join("; ");
  const refusedScopeMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const entry of refusedScopeEntries) {
      const datesText = inScopeText(entry);
      map.set(entry.id, datesText ? auditT("inScopeDatesText", { datesText }) : auditT("notInScopeOnAnyDay"));
    }
    return map;
  }, [auditT, refusedScopeEntries]);

  return (
    <>
      <Selector
        label={auditT("auditType")} status={typeStatus}
        labelTooltip={auditT("pointInTimeAuditsAreJudgedAtADate")}
        placeholder={auditT("chooseTheAuditType")}
        options={assuranceTypes().map(({ value: type, label, description }) => ({ value: type, label, description }))}
        value={value.type}
        onChange={(type) => onChange({ ...value, type: (type ?? undefined) as AssuranceType | undefined })}
        isRequired
        isDisabled={disabled}
      />
      {dates}
      <TextInput
        label={auditT("auditorFirm")}
        value={value.firm}
        onChange={(nextFirm) => onChange({ ...value, firm: nextFirm })}
        isOptional
        isDisabled={disabled}
        status={firm.length > TITLE_MAX
          ? { type: "error", message: auditT("useAtMostLimitCharacters", { limit: inlineCount(TITLE_MAX) }) }
          : undefined}
      />
      <Selector
        label={auditT("frameworkPack")}
        labelTooltip={registerDescription(packs, auditT("packsThisWorkspaceImportedOrActivated"))}
        placeholder={packs.status === "loading"
          ? auditT("audit-review:loadingFrameworks")
          : packs.status === "ready" && packs.items.length === 0
            ? auditT("noFrameworkPacksRecordedYet")
            : auditT("chooseAPackAndEdition")}
        options={picker.offered.map((pack) => ({ value: packKey(pack), label: frameworkName(pack), description: auditT("editionEdition", { edition: pack.edition }) }))}
        value={picker.value}
        onChange={(pack) => onChange({ ...value, pack: pack ?? undefined })}
        isOptional
        isDisabled={disabled || !usable(packs)}
      />
      <ContentStack as="section" aria-labelledby="engagement-scope-heading">
        <RowWithAction
          summary={(
            <TightStack>
              <Heading id="engagement-scope-heading" level={3} accessibilityLevel={2}>{auditT("programScope")}</Heading>
              <Text color="secondary">{auditT("systemsEntitiesAndEnvironmentsThisAuditCovers")}{value.scopeEntries.length > 0 ? auditT("valueSelected", { value: inlineCount(value.scopeEntries.length) }) : ""}
              </Text>
            </TightStack>
          )}
          action={(
            <Button
              type="button"
              label={scopeOpen ? auditT("hideScopeChoices") : auditT("chooseScopeEntries")}
              variant="secondary"
              aria-expanded={scopeOpen}
              aria-controls={scopeOpen ? "engagement-scope-choices" : undefined}
              isDisabled={disabled}
              onClick={() => setScopeOpen((open) => !open)}
            />
          )}
        />
        {refusedScope && (
          <FieldStatus type="error" variant="detached" message={auditT("notInScopeOnTheseDatesRefusedScope", { refusedScope })} />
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
