import { useQuery } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../../api";
import { createRequestId } from "../../shared/requestId";
import { TITLE_MAX } from "../../shared/limits";
import type { SavedField } from "../../shared/savedChanges";
import { DateText } from "../../ui/DateText";
import { formatCount } from "../../ui/format";
import { SavedChangesNotice } from "../../ui/forms/SavedChangesNotice";
import { useMissingInput, type MissingInput } from "../../ui/forms/useMissingInput";
import { useNewerRecord } from "../../ui/forms/useNewerRecord";
import { InlineFacts } from "../../ui/layout";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { characterCount } from "../catalog";
import { formatInlineCount } from "../labels";
import type { IctSectionName, Item, Section } from "../sections";
import { vendorSectionQuery } from "../queries";
import type { Vendor } from "../transport";
import { countryName, countryNames } from "./choices";
import { ContractFields } from "./ContractFields";
import {
  companiesOf, contractToSave, EMPTY_CONTRACT, EMPTY_PROVIDER, EMPTY_SUBCONTRACTOR, functionLabel, isCriticalContract, isLei, isPersonalNumber, possibleRecipients, processesData,
  providerToSave, subcontractorToSave,
} from "./facts";
import { ProviderFields } from "./ProviderFields";
import { doraRegisterQuery } from "./queries";
import { SubcontractorFields } from "./SubcontractorFields";
import type { IctContract, IctProvider, IctSubcontractor } from "./transport";

type Props = {
  section: IctSectionName;
  /** The section as last read; a refused save replaces it, and the form takes over what changed in its row. */
  base: Section;
  /** The row's place in `base`; one past the end for a row that is added. */
  index: number;
  access: WorkspaceAccess;
  vendor: Vendor;
  busy: boolean;
  error?: string;
  onClose: () => void;
  onSave: (item: Item, requestId: string) => void;
};

/** One contract for ICT services, who the vendor is as their provider, or one of its subcontractors. */
export function IctDrawer(props: Props) {
  switch (props.section) {
    case "ictContracts": return <ContractDrawer {...props} />;
    case "ictProvider": return <ProviderDrawer {...props} />;
    case "ictSubcontractors": return <SubcontractorDrawer {...props} />;
  }
}

/** The draft of one row, with its request: a changed draft is a new request. */
function useDraft<T extends IctContract | IctProvider | IctSubcontractor>({ base, index, busy, error, onSave }: Props, empty: T, fields: SavedField<T>[], toSave: (row: T) => T) {
  const current = base.items[index] as T | undefined;
  const [initial] = useState(current ?? empty);
  const [row, setRow] = useState(initial);
  const request = useRef(createRequestId("vendor"));
  const change = (next: Partial<T>) => {
    request.current = createRequestId("vendor");
    setRow((last) => ({ ...last, ...next }));
  };
  const newer = useNewerRecord<T>({
    record: current && base,
    valuesOf: () => current ?? initial,
    draft: row,
    fields,
    apply: change,
    isBusy: busy,
    hasError: !!error,
    resend: submit,
  });
  function submit() {
    newer.onSave();
    onSave(toSave(row), request.current);
  }
  const isDirty = JSON.stringify(current ?? initial) !== JSON.stringify(row);
  return { current, row, change, submit, isDirty, changes: newer.changes };
}

function useFormWords({ vendor, base, section }: Props, isNew: boolean) {
  const { t } = useTranslation("vendors");
  const title = t(`records.${section}.${isNew ? "add" : "edit"}`);
  return {
    title,
    subtitle: isNew ? vendor.name : t("records.revision", { name: vendor.name, number: formatInlineCount(base.revision) }),
    cancelLabel: t("cancel"),
    submitLabel: isNew ? title : t("records.save"),
    unchanged: t("changeRequired"),
    required: t("records.required"),
    limit: t("characterLimit", { number: formatInlineCount(TITLE_MAX) }),
    future: t("records.future"),
    none: t("noneRecorded"),
  };
}

const tooLong = (value: string | null | undefined) => characterCount(value?.trim() ?? "") > TITLE_MAX;

function ContractDrawer(props: Props) {
  const { t } = useTranslation("dora-register");
  const words = useFormWords(props, !props.base.items[props.index]);
  const { none } = words;
  const answer = (value: boolean | null | undefined) => value == null ? none : t(value ? "yes" : "no");
  const count = (value: number | null | undefined) => value == null ? none : formatCount(value);
  const day = (value: string | null | undefined) => value ? <DateText value={value} /> : none;
  const places = (codes: string[]) => codes.length > 0 ? countryNames(codes) : none;
  const register = useQuery(doraRegisterQuery(props.access)).data;
  const functions = register?.functions.map((entry) => entry.function) ?? [];
  const companies = register ? companiesOf(register, t("unnamedEntity")) : [];
  const users = [...companies, ...(register?.group ?? []).filter(({ unit }) => unit.isBranch).map(({ unit }) => ({ number: unit.number!, name: unit.name }))];
  const userNames = (numbers: number[]) => users.filter(({ number }) => numbers.includes(number)).map(({ name }) => name).join(", ") || none;
  const recorded = [...register?.vendors ?? [], ...register?.withoutContract ?? []];
  const isIntraGroup = recorded.some(({ id, isIntraGroup }) => id === props.vendor.id && isIntraGroup);
  // The provider in the group relies on contracts with others, never on its own.
  const linkable = recorded.filter(({ id }) => id !== props.vendor.id).flatMap(({ contracts }) => contracts.map(({ reference }) => reference));
  const functionNames = (numbers: number[]) =>
    functions.filter(({ number }) => number != null && numbers.includes(number)).map((entry) => functionLabel(entry, companies)).join(", ") || none;
  const { current, row, change, submit, isDirty, changes } = useDraft<IctContract>(props, EMPTY_CONTRACT, [
    { key: "reference", label: t("reference"), show: (row) => <bdi>{row.reference}</bdi> },
    { key: "arrangement", label: t("arrangement"), show: (row) => t(`arrangements.${row.arrangement}`) },
    { key: "overarchingReference", label: t("fact.overarching_contract"), show: (row) => row.overarchingReference ?? none },
    { key: "services", label: t("fact.services"), show: (row) => row.services.map((service) => t(`services.${service}`)).join(", ") || none },
    { key: "startsOn", label: t("fact.start_date"), show: (row) => day(row.startsOn) },
    { key: "isOpenEnded", label: t("openEnded"), show: (row) => answer(row.isOpenEnded) },
    { key: "endsOn", label: t("fact.end_date"), show: (row) => day(row.endsOn) },
    { key: "endReason", label: t("fact.end_reason"), show: (row) => row.endReason ? t(`endReasons.${row.endReason}`) : none },
    { key: "currency", label: t("currency"), show: (row) => row.currency ?? none },
    { key: "annualCost", label: t("fact.annual_cost"), show: (row) => count(row.annualCost) },
    { key: "functions", label: t("fact.functions"), show: (row) => functionNames(row.functions) },
    { key: "supportsCritical", label: t("supportsCritical"), show: (row) => answer(row.supportsCritical) },
    { key: "noticeDays", label: t("fact.notice_period"), show: (row) => count(row.noticeDays) },
    { key: "providerNoticeDays", label: t("fact.provider_notice_period"), show: (row) => count(row.providerNoticeDays) },
    { key: "governingLaw", label: t("fact.governing_law"), show: (row) => row.governingLaw ? countryName(row.governingLaw) : none },
    { key: "serviceCountries", label: t("fact.service_countries"), show: (row) => places(row.serviceCountries) },
    { key: "reliance", label: t("fact.reliance"), show: (row) => row.reliance ? t(`reliances.${row.reliance}`) : none },
    { key: "storesData", label: t("fact.data_storage"), show: (row) => answer(row.storesData) },
    { key: "storageCountries", label: t("fact.storage_countries"), show: (row) => places(row.storageCountries) },
    { key: "sensitivity", label: t("fact.data_sensitivity"), show: (row) => row.sensitivity ? t(`sensitivities.${row.sensitivity}`) : none },
    { key: "processesData", label: t("fact.data_processing"), show: (row) => answer(processesData(row)) },
    { key: "processingCountries", label: t("fact.processing_countries"), show: (row) => places(row.processingCountries) },
    { key: "substitutability", label: t("fact.substitutability"), show: (row) => row.substitutability ? t(`substitutabilities.${row.substitutability}`) : none },
    { key: "substitutionBarrier", label: t("fact.substitution_barrier"), show: (row) => row.substitutionBarrier ? t(`barriers.${row.substitutionBarrier}`) : none },
    { key: "reintegration", label: t("fact.reintegration"), show: (row) => row.reintegration ? t(`reintegrations.${row.reintegration}`) : none },
    { key: "impact", label: t("fact.service_impact"), show: (row) => row.impact ? t(`impacts.${row.impact}`) : none },
    { key: "hasExitPlan", label: t("fact.exit_plan"), show: (row) => answer(row.hasExitPlan) },
    { key: "isAudited", label: t("audited"), show: (row) => answer(row.isAudited) },
    { key: "lastAuditOn", label: t("fact.last_audit"), show: (row) => day(row.lastAuditOn) },
    { key: "alternatives", label: t("fact.alternatives"), show: (row) => row.alternatives ? t(`assessments.${row.alternatives}`) : none },
    { key: "alternativeProvider", label: t("alternativeProvider"), show: (row) => row.alternativeProvider ?? none },
    { key: "hasSubcontractors", label: t("hasSubcontractors"), show: (row) => answer(row.hasSubcontractors) },
    { key: "signedBy", label: t("fact.contract_signer"), show: (row) => row.signedBy == null ? none : userNames([row.signedBy]) },
    { key: "users", label: t("fact.contract_users"), show: (row) => userNames(row.users) },
    { key: "linkedContracts", label: t("fact.linked_contract"), show: (row) => row.linkedContracts.join(", ") || none },
    // While the register is not read, nobody knows whether the vendor is in the group: the answer stays.
  ], (row) => contractToSave(row, isIntraGroup || !register));
  const subcontractors = useQuery(vendorSectionQuery(props.access, props.vendor.id, "ictSubcontractors")).data?.items ?? [];
  const hasRecordedSubcontractor = !!current && subcontractors.some((item) => "contracts" in item && item.contracts.includes(current.reference));
  const isTaken = props.base.items.some((item, at) =>
    at !== props.index && "reference" in item && item.reference === row.reference.trim());
  const isReversed = Boolean(!row.isOpenEnded && row.startsOn && row.endsOn && row.endsOn < row.startsOn);
  const isCritical = isCriticalContract(row, functions);
  const isShown = { audit: isCritical && row.isAudited, alternative: isCritical && row.alternatives === "yes" };
  // The server compares the audit with the current UTC day.
  const isFutureAudit = Boolean(isShown.audit && row.lastAuditOn && row.lastAuditOn > new Date().toISOString().slice(0, 10));
  const missing: MissingInput<"reference" | "endsOn" | "currency" | "lastAuditOn" | "alternativeProvider"> | null = !row.reference.trim() ? ["reference", words.required]
    : tooLong(row.reference) ? ["reference", words.limit]
      : isTaken ? ["reference", t("referenceTaken")]
        : isReversed ? ["endsOn", t("reversed")]
          : row.annualCost != null && !row.currency ? ["currency", words.required]
            : isFutureAudit ? ["lastAuditOn", words.future]
              : isShown.alternative && tooLong(row.alternativeProvider) ? ["alternativeProvider", words.limit] : null;
  const { showMissing, missingStatus } = useMissingInput(missing);
  return (
    <FormDrawer size="wide" title={words.title} subtitle={words.subtitle} cancelLabel={words.cancelLabel} submitLabel={words.submitLabel}
      isSubmitting={props.busy} isDirty={isDirty} disabledReason={current && !isDirty ? words.unchanged : undefined}
      onMissing={showMissing} error={props.error} onSubmit={submit} onClose={props.onClose}>
      {changes.length > 0 && <SavedChangesNotice changes={changes} />}
      <ContractFields row={row} change={change} isDisabled={props.busy} missingStatus={missingStatus}
        countries={register?.countries ?? []} functions={functions} companies={companies} users={users}
        linkable={isIntraGroup ? linkable : undefined} hasRecordedSubcontractor={hasRecordedSubcontractor}
        overarching={(register?.overarchingReferences ?? []).filter((reference) => reference !== row.reference.trim())} />
    </FormDrawer>
  );
}

type CodeField = "code" | "latinName" | "parentCode" | "parentName" | "parentLatinName";

/** How the notice of a colleague's change names a provider's values, and what keeps them from being saved. */
function useProviderWords(words: ReturnType<typeof useFormWords>) {
  const { t } = useTranslation("dora-register");
  const { none } = words;
  const code = (kind: IctProvider["codeType"], value: string | null | undefined) =>
    !kind || !(value || isPersonalNumber(kind)) ? none : [t(`codeTypes.${kind}`), value].filter(Boolean).join(" ");
  const fields: SavedField<IctProvider>[] = [
    { key: "person", label: t("fact.provider_person"), show: (row) => row.person ? t(`people.${row.person}`) : none },
    { key: "code", label: t("fact.provider_code"), show: (row) => code(row.codeType, row.code) },
    { key: "latinName", label: t("fact.latin_name"), show: (row) => row.latinName ?? none },
    { key: "country", label: t("fact.provider_country"), show: (row) => row.country ? countryName(row.country) : none },
    { key: "hasParent", label: t("fact.provider_parent"), show: (row) => row.hasParent == null ? none : t(row.hasParent ? "yes" : "no") },
    { key: "parentCode", label: t("parentCode"), show: (row) => code(row.parentCodeType, row.parentCode) },
    { key: "parentName", label: t("fact.parent_name"), show: (row) => row.parentName ?? none },
    { key: "parentLatinName", label: t("fact.parent_latin_name"), show: (row) => row.parentLatinName ?? none },
    { key: "parentCountry", label: t("fact.parent_country"), show: (row) => row.parentCountry ? countryName(row.parentCountry) : none },
  ];
  const codeProblem = (kind: IctProvider["codeType"], value: string | null | undefined): string | undefined => {
    if (!value?.trim()) return undefined;
    if (!kind) return t("codeTypeRequired");
    if (tooLong(value)) return words.limit;
    return kind === "lei" && !isLei(value) ? t("wrongLei") : undefined;
  };
  const missingIn = (row: IctProvider): MissingInput<CodeField> | null => {
    const ownProblem = isPersonalNumber(row.codeType) ? undefined : codeProblem(row.codeType, row.code);
    const parentProblem = row.hasParent ? codeProblem(row.parentCodeType, row.parentCode) : undefined;
    return ownProblem ? ["code", ownProblem] : tooLong(row.latinName) ? ["latinName", words.limit]
      : parentProblem ? ["parentCode", parentProblem] : tooLong(row.parentName) ? ["parentName", words.limit]
        : tooLong(row.parentLatinName) ? ["parentLatinName", words.limit] : null;
  };
  return { fields, missingIn };
}

function ProviderDrawer(props: Props) {
  const words = useFormWords(props, !props.base.items[props.index]);
  const { fields, missingIn } = useProviderWords(words);
  const { row, change, submit, isDirty, changes } = useDraft<IctProvider>(props, EMPTY_PROVIDER, fields, providerToSave);
  const register = useQuery(doraRegisterQuery(props.access)).data;
  const { showMissing, missingStatus } = useMissingInput(missingIn(row));
  return (
    <FormDrawer size="wide" title={words.title} subtitle={words.subtitle} cancelLabel={words.cancelLabel} submitLabel={words.submitLabel}
      isSubmitting={props.busy} isDirty={isDirty} disabledReason={isDirty ? undefined : words.unchanged}
      onMissing={showMissing} error={props.error} onSubmit={submit} onClose={props.onClose}>
      {changes.length > 0 && <SavedChangesNotice changes={changes} />}
      <ProviderFields row={row} change={change} isDisabled={props.busy} missingStatus={missingStatus}
        countries={register?.countries ?? []} legalName={props.vendor.legalEntity ?? ""} />
    </FormDrawer>
  );
}

function SubcontractorDrawer(props: Props) {
  const { t } = useTranslation("dora-register");
  const words = useFormWords(props, !props.base.items[props.index]);
  const { none } = words;
  const provider = useProviderWords(words);
  const vendorName = props.vendor.legalEntity ?? props.vendor.name;
  const recipientNames = (row: IctSubcontractor) => [...(row.servesVendor ? [vendorName] : []), ...row.recipients].join(", ") || none;
  const { current, row, change, submit, isDirty, changes } = useDraft<IctSubcontractor>(props, EMPTY_SUBCONTRACTOR, [
    { key: "name", label: t("subcontractorName"), show: (row) => <bdi>{row.name}</bdi> },
    { key: "contracts", label: t("fact.subcontractor_contract"), show: (row) => row.contracts.join(", ") || none },
    { key: "services", label: t("fact.subcontractor_services"), show: (row) => row.services.map((service) => t(`services.${service}`)).join(", ") || none },
    { key: "servesVendor", label: t("recipient"), show: recipientNames },
    { key: "recipients", label: t("recipient"), show: recipientNames },
    { key: "provider", label: t("identification"), show: (row) => <InlineFacts items={provider.fields.map(({ label, show }) => <>{label}: {show(row.provider)}</>)} /> },
  ], subcontractorToSave);
  const register = useQuery(doraRegisterQuery(props.access)).data;
  const contracts = useQuery(vendorSectionQuery(props.access, props.vendor.id, "ictContracts")).data?.items ?? [];
  const others = props.base.items as IctSubcontractor[];
  const isTaken = others.some((item, at) => at !== props.index && item.name === row.name.trim());
  const { showMissing, missingStatus } = useMissingInput<"name" | CodeField>(
    !row.name.trim() ? ["name", words.required] : tooLong(row.name) ? ["name", words.limit]
      : isTaken ? ["name", t("subcontractorTaken")] : provider.missingIn(row.provider),
  );
  return (
    <FormDrawer size="wide" title={words.title} subtitle={words.subtitle} cancelLabel={words.cancelLabel} submitLabel={words.submitLabel}
      isSubmitting={props.busy} isDirty={isDirty} disabledReason={current && !isDirty ? words.unchanged : undefined}
      onMissing={showMissing} error={props.error} onSubmit={submit} onClose={props.onClose}>
      {changes.length > 0 && <SavedChangesNotice changes={changes} />}
      <SubcontractorFields row={row} change={change} isDisabled={props.busy} nameStatus={missingStatus("name")} vendorName={vendorName}
        contracts={contracts.filter((item): item is IctContract => "reference" in item)} recipients={possibleRecipients(current?.name, others)} />
      <ProviderFields row={row.provider} change={(next) => change({ provider: { ...row.provider, ...next } })} isDisabled={props.busy}
        missingStatus={missingStatus} countries={register?.countries ?? []} legalName={row.name} title={t("identification")} />
    </FormDrawer>
  );
}
