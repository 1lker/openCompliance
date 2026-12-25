import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { useQuery } from "@tanstack/react-query";
import { useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import type { PackSummary } from "../framework-packs/transport";
import { resolveLanguage } from "../i18n";
import { BASE_TEMPLATE_LANGUAGE, templateIn } from "../policies/templatesTransport";
import type { ProgramAnswers } from "../program-profile/transport";
import { libraryQuery } from "../starter-controls/queries";
import { starterRisksQuery } from "../starter-risks/queries";
import { Actions } from "../ui/layout";
import { OnboardingNote, OptionFold } from "../ui/onboarding";
import { Notice } from "../ui/states";
import { catalogMark } from "../vendors/catalog";
import { catalogQuery } from "../vendors/queries";
import { Mark } from "../ui/marks/Mark";
import {
  NO_PICKS, holdsPolicy, ledgerPicks, newLedger, offeredVendors, policyTemplatesQuery, PROGRAM_GROUPS, programRecordsQuery, startingControls, suggestedPolicies,
  suggestedRisks, suggestedVendors, type ProgramGroup, type ProgramPicks,
} from "./programStart";
import type { MarkRef } from "../ui/marks/manifest";

type Choice = { id: string; label: string; mark?: MarkRef | null };

/**
 * The drafts the flow offers and which of them are picked: the rules' picks until the person changes a group. What they
 * changed by hand stays when an earlier answer changes, less what is then no longer offered. The drafts are read once
 * the flow reaches the step before, so the step opens filled in.
 */
export function useProgramStart({ access, isEnabled, packs, answers, tools }: {
  access: WorkspaceAccess;
  isEnabled: boolean;
  /** The packs of the frameworks chosen in the flow and of the active ones. */
  packs: readonly PackSummary[];
  answers: ProgramAnswers;
  tools: readonly string[];
}) {
  const { i18n } = useTranslation("onboarding");
  const language = resolveLanguage(i18n.language, BASE_TEMPLATE_LANGUAGE);
  const controls = useQuery({ ...libraryQuery(access), enabled: isEnabled });
  const templates = useQuery({ ...policyTemplatesQuery(access), enabled: isEnabled });
  const risks = useQuery({ ...starterRisksQuery(access, language === "tr" ? "tr" : "en"), enabled: isEnabled });
  const catalog = useQuery({ ...catalogQuery(access), enabled: isEnabled });
  const records = useQuery({ ...programRecordsQuery(access), enabled: isEnabled });
  // A group that is off keeps its own picks aside, so that ticking it again brings those back.
  const [changed, setChanged] = useState<Partial<ProgramPicks>>({});
  const [off, setOff] = useState<readonly ProgramGroup[]>([]);
  const [kept, setKept] = useState<ProgramPicks>();
  // What a try that failed halfway added stays offered and picked like the rest, though the registers now hold it.
  const ledger = useRef(newLedger());
  const [made, setMade] = useState(NO_PICKS);

  const read = [controls, templates, risks, catalog, records];
  const isReady = read.every(({ data }) => data !== undefined);
  const failed = read.filter(({ data, isError }) => isError && data === undefined);

  const { choices, suggested } = useMemo((): { choices: Record<ProgramGroup, Choice[]>; suggested: ProgramPicks } => {
    const none = { choices: { controls: [], policies: [], risks: [], vendors: [] }, suggested: NO_PICKS };
    if (!controls.data || !templates.data || !risks.data || !catalog.data || !records.data) return none;
    const held = records.data;
    const first = (ids: readonly string[], list: Choice[]) =>
      [...list].sort((a, b) => Number(ids.includes(b.id)) - Number(ids.includes(a.id)));
    const within = (ids: readonly string[], list: readonly Choice[]) => ids.filter((id) => list.some((choice) => choice.id === id));

    const controlIds = [...new Set([...made.controls, ...startingControls(controls.data, packs)])];
    const policyIds = suggestedPolicies(templates.data, packs);
    const policies = first(policyIds, templates.data.filter((template) => made.policies.includes(template.id) || !holdsPolicy(held, template))
      .map((template) => ({ id: template.id, label: templateIn(template, language).template.title })));
    const riskIds = suggestedRisks(risks.data, answers);
    const offeredRisks = first(riskIds, risks.data.entries.filter(({ id, riskId }) => riskId === null || made.risks.includes(id)).map(({ id, title }) => ({ id, label: title })));
    const vendorIds = suggestedVendors(catalog.data.vendors, tools);
    const vendors = offeredVendors(catalog.data.vendors, vendorIds)
      .filter(({ id, name }) => made.vendors.includes(id) || (!held.catalogVendorIds.includes(id) && !held.vendorNames.includes(name.toLowerCase())))
      .map((vendor) => ({ id: vendor.id, label: vendor.name, mark: catalogMark(vendor) }));
    return {
      choices: { controls: controlIds.map((id) => ({ id, label: id })), policies, risks: offeredRisks, vendors },
      suggested: {
        controls: controlIds, policies: within(policyIds, policies), risks: within(riskIds, offeredRisks), vendors: within(vendorIds, vendors),
      },
    };
  }, [controls.data, templates.data, risks.data, catalog.data, records.data, packs, answers, tools, language, made]);

  const offered = (group: ProgramGroup, ids: readonly string[]) => ids.filter((id) => choices[group].some((choice) => choice.id === id));
  const picksOf = (group: ProgramGroup) => (off.includes(group) ? [] : offered(group, changed[group] ?? suggested[group]));
  const picks: ProgramPicks = kept
    ?? { controls: picksOf("controls"), policies: picksOf("policies"), risks: picksOf("risks"), vendors: picksOf("vendors") };

  function pick(group: ProgramGroup, ids: readonly string[]) {
    setKept(undefined);
    setOff(off.filter((other) => other !== group));
    setChanged({ ...changed, [group]: ids });
  }

  return {
    language,
    templates: templates.data ?? [],
    vendors: catalog.data?.vendors ?? [],
    choices,
    suggested,
    picks,
    /** What the registers already hold, so that the last page of a setup taken up again does not offer to start it. */
    held: {
      controls: controls.data !== undefined && packs.length > 0 && choices.controls.length === 0,
      policies: (records.data?.policies.length ?? 0) > 0,
      risks: risks.data?.entries.some(({ riskId }) => riskId !== null) ?? false,
    },
    isReady,
    isFailed: failed.length > 0,
    hasChoices: PROGRAM_GROUPS.some((group) => choices[group].length > 0),
    retry: () => { for (const query of failed) void query.refetch(); },
    pick,
    /** Leaves a whole group out. */
    turnOff: (group: ProgramGroup) => {
      setKept(undefined);
      setOff([...off, group]);
    },
    /** Takes a group in again with the person's own picks, or the rules' where there are none. False when both are empty. */
    turnOn: (group: ProgramGroup) => {
      const own = offered(group, changed[group] ?? []);
      const ids = own.length ? own : suggested[group];
      if (!ids.length) return false;
      setKept(undefined);
      setOff(off.filter((other) => other !== group));
      if (!own.length) setChanged({ ...changed, [group]: undefined });
      return true;
    },
    clear: () => {
      setKept(undefined);
      setOff(PROGRAM_GROUPS);
    },
    ledger: ledger.current,
    /** Keeps the picks as they are while they are created. */
    keep: () => setKept(picks),
    /** After a try to create the picks, also one that failed. */
    settle: () => setMade(ledgerPicks(ledger.current)),
    /** An earlier answer changed: the rules pick again for the groups the person left alone. */
    release: () => setKept(undefined),
  };
}

export type ProgramStart = ReturnType<typeof useProgramStart>;

/** The step's groups, each ticked from the answers, with its own list to change under it. */
export function ProgramStep({ start, onRetry }: { start: ProgramStart; onRetry: () => void }) {
  const { t } = useTranslation("onboarding");
  const [open, setOpen] = useState<ProgramGroup>();
  const [showsAll, setShowsAll] = useState<readonly ProgramGroup[]>([]);
  const { choices, picks, suggested } = start;

  if (start.isFailed) {
    return <Notice status="error" title={t("start.failed")} action={<Button label={t("start.retry")} variant="secondary" onClick={onRetry} />} />;
  }
  if (!start.isReady) return <OnboardingNote>{t("start.loading")}</OnboardingNote>;
  const groups = PROGRAM_GROUPS.filter((group) => choices[group].length > 0);
  if (!start.hasChoices) return <OnboardingNote>{t("start.nothingLeft")}</OnboardingNote>;

  return groups.map((group) => {
    const all = choices[group];
    const picked = picks[group].filter((id) => all.some((choice) => choice.id === id));
    // The suggested ones come first and vendors are few: the rest of a long library waits behind "Show all".
    const isShort = group === "vendors" || suggested[group].length === 0 || showsAll.includes(group);
    const listed = isShort ? all : all.filter(({ id }) => suggested[group].includes(id) || picked.includes(id));
    // Ticking a group with nothing to bring back opens its list: there is nothing to pick for the person.
    const toggle = () => {
      if (picked.length) start.turnOff(group);
      else if (!start.turnOn(group)) setOpen(group);
    };
    return (
      <OptionFold key={group} title={t(`start.${group}`)} supporting={t(`start.${group}Detail`)}
        count={t("start.selected", { selected: picked.length, total: all.length })}
        isSelected={picked.length > 0} isPartial={picked.length < all.length} onToggle={toggle}
        chooseLabel={t("start.choose")} isOpen={open === group} onOpenChange={(isOpen) => setOpen(isOpen ? group : undefined)}>
        {group === "controls" ? undefined : (
          <>
            <CheckboxList label={t(`start.${group}`)} isLabelHidden value={[...picked]} onChange={(ids) => start.pick(group, ids)}>
              {listed.map(({ id, label, mark }) => (
                <CheckboxListItem key={id} value={id} label={mark ? <Mark kind={mark.kind} id={mark.id} inline>{label}</Mark> : label} />
              ))}
            </CheckboxList>
            {listed.length < all.length && (
              <Actions>
                <Button label={t("start.showAll", { total: all.length })} variant="ghost" onClick={(event) => {
                  // The button goes away, so the focus moves to the first choice it brought.
                  const list = event.currentTarget.closest("[data-choices]");
                  const first = all.findIndex((choice) => !listed.includes(choice));
                  setShowsAll([...showsAll, group]);
                  requestAnimationFrame(() => list?.querySelectorAll<HTMLElement>('input[type="checkbox"]')[first]?.focus());
                }} />
              </Actions>
            )}
          </>
        )}
      </OptionFold>
    );
  });
}
