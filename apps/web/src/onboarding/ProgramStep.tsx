import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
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
  NO_PICKS, offeredVendors, policyTemplatesQuery, PROGRAM_GROUPS, programRecordsQuery, startingControls, suggestedPolicies,
  suggestedRisks, suggestedVendors, type ProgramGroup, type ProgramPicks,
} from "./programStart";
import type { MarkRef } from "../ui/marks/manifest";

type Choice = { id: string; label: string; mark?: MarkRef | null };

/**
 * The drafts the flow offers and which of them are picked: the rules' picks until the person changes a group. They are
 * read once the flow reaches the step before, so the step opens filled in.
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
  const [changed, setChanged] = useState<Partial<ProgramPicks>>({});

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

    const controlIds = startingControls(controls.data, packs);
    const policyIds = suggestedPolicies(templates.data, packs);
    const policies = first(policyIds, templates.data.filter(({ id }) => !held.policies.some(({ templateId }) => templateId === id))
      .map((template) => ({ id: template.id, label: templateIn(template, language).template.title })));
    const riskIds = suggestedRisks(risks.data, answers);
    const offeredRisks = first(riskIds, risks.data.entries.filter(({ riskId }) => riskId === null).map(({ id, title }) => ({ id, label: title })));
    const vendorIds = suggestedVendors(catalog.data.vendors, tools);
    const vendors = offeredVendors(catalog.data.vendors, vendorIds)
      .filter(({ id, name }) => !held.catalogVendorIds.includes(id) && !held.vendorNames.includes(name.toLowerCase()))
      .map((vendor) => ({ id: vendor.id, label: vendor.name, mark: catalogMark(vendor) }));
    return {
      choices: { controls: controlIds.map((id) => ({ id, label: id })), policies, risks: offeredRisks, vendors },
      suggested: {
        controls: controlIds, policies: within(policyIds, policies), risks: within(riskIds, offeredRisks), vendors: within(vendorIds, vendors),
      },
    };
  }, [controls.data, templates.data, risks.data, catalog.data, records.data, packs, answers, tools, language]);

  const picks: ProgramPicks = { ...suggested, ...changed };
  return {
    language,
    templates: templates.data ?? [],
    vendors: catalog.data?.vendors ?? [],
    choices,
    suggested,
    picks,
    isReady,
    isFailed: failed.length > 0,
    retry: () => { for (const query of failed) void query.refetch(); },
    pick: (group: ProgramGroup, ids: readonly string[]) => setChanged((current) => ({ ...current, [group]: ids })),
    clear: () => setChanged(NO_PICKS),
    /** Keeps the picks as they are while they are created: the rules would drop each one the registers then hold. */
    keep: () => setChanged(picks),
    /** An earlier answer changed: the rules pick again. */
    reset: () => setChanged({}),
  };
}

export type ProgramStart = ReturnType<typeof useProgramStart>;

/** The step's groups, each ticked from the answers, with its own list to change under it. */
export function ProgramStep({ start }: { start: ProgramStart }) {
  const { t } = useTranslation("onboarding");
  const [open, setOpen] = useState<ProgramGroup>();
  const [showsAll, setShowsAll] = useState<readonly ProgramGroup[]>([]);
  const { choices, picks, suggested } = start;

  if (start.isFailed) {
    return <Notice status="error" title={t("start.failed")} action={<Button label={t("start.retry")} variant="secondary" onClick={start.retry} />} />;
  }
  if (!start.isReady) return <OnboardingNote>{t("start.loading")}</OnboardingNote>;
  const groups = PROGRAM_GROUPS.filter((group) => choices[group].length > 0);
  if (!groups.length) return <OnboardingNote>{t("start.nothingLeft")}</OnboardingNote>;

  return groups.map((group) => {
    const all = choices[group];
    const picked = picks[group].filter((id) => all.some((choice) => choice.id === id));
    // The suggested ones come first and vendors are few: the rest of a long library waits behind "Show all".
    const isShort = group === "vendors" || suggested[group].length === 0 || showsAll.includes(group);
    const listed = isShort ? all : all.filter(({ id }) => suggested[group].includes(id) || picked.includes(id));
    // Ticking a group the rules left empty opens its list: there is nothing to pick for the person.
    const toggle = () => {
      if (picked.length) start.pick(group, []);
      else if (suggested[group].length) start.pick(group, suggested[group]);
      else setOpen(group);
    };
    return (
      <OptionFold key={group} title={t(`start.${group}`)} supporting={t(`start.${group}Detail`)}
        count={t("start.selected", { selected: picked.length, total: all.length })}
        isSelected={picked.length > 0} onToggle={toggle}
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
                <Button label={t("start.showAll", { total: all.length })} variant="ghost" onClick={() => setShowsAll([...showsAll, group])} />
              </Actions>
            )}
          </>
        )}
      </OptionFold>
    );
  });
}
