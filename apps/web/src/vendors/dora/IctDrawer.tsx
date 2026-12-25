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
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { characterCount } from "../catalog";
import { formatInlineCount } from "../labels";
import type { IctSectionName, Item, Section } from "../sections";
import type { Vendor } from "../transport";
import { countryName, countryNames } from "./choices";
import { ContractFields } from "./ContractFields";
import { contractToSave, EMPTY_CONTRACT, EMPTY_PROVIDER, isLei, isPersonalNumber, providerToSave } from "./facts";
import { ProviderFields } from "./ProviderFields";
import { doraRegisterQuery } from "./queries";
import type { IctContract, IctProvider } from "./transport";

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

/** One contract for ICT services, or who the vendor is as their provider. */
export function IctDrawer(props: Props) {
  return props.section === "ictContracts" ? <ContractDrawer {...props} /> : <ProviderDrawer {...props} />;
}

/** The draft of one row, with its request: a changed draft is a new request. */
function useDraft<T extends IctContract | IctProvider>({ base, index, busy, error, onSave }: Props, empty: T, fields: SavedField<T>[], toSave: (row: T) => T) {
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
    { key: "supportsCritical", label: t("fact.criticality"), show: (row) => answer(row.supportsCritical) },
    { key: "noticeDays", label: t("fact.notice_period"), show: (row) => count(row.noticeDays) },
    { key: "providerNoticeDays", label: t("fact.provider_notice_period"), show: (row) => count(row.providerNoticeDays) },
    { key: "governingLaw", label: t("fact.governing_law"), show: (row) => row.governingLaw ? countryName(row.governingLaw) : none },
    { key: "serviceCountries", label: t("fact.service_countries"), show: (row) => places(row.serviceCountries) },
    { key: "reliance", label: t("fact.reliance"), show: (row) => row.reliance ? t(`reliances.${row.reliance}`) : none },
    { key: "storesData", label: t("fact.data_storage"), show: (row) => answer(row.storesData) },
    { key: "storageCountries", label: t("fact.storage_countries"), show: (row) => places(row.storageCountries) },
    { key: "sensitivity", label: t("fact.data_sensitivity"), show: (row) => row.sensitivity ? t(`sensitivities.${row.sensitivity}`) : none },
    { key: "processingCountries", label: t("processingCountries"), show: (row) => places(row.processingCountries) },
  ], contractToSave);
  const register = useQuery(doraRegisterQuery(props.access)).data;
  const isTaken = props.base.items.some((item, at) =>
    at !== props.index && "reference" in item && item.reference === row.reference.trim());
  const isReversed = Boolean(!row.isOpenEnded && row.startsOn && row.endsOn && row.endsOn < row.startsOn);
  const missing: MissingInput<"reference" | "endsOn" | "currency"> | null = !row.reference.trim() ? ["reference", words.required]
    : tooLong(row.reference) ? ["reference", words.limit]
      : isTaken ? ["reference", t("referenceTaken")]
        : isReversed ? ["endsOn", t("reversed")]
          : row.annualCost != null && !row.currency ? ["currency", words.required] : null;
  const { showMissing, missingStatus } = useMissingInput(missing);
  return (
    <FormDrawer size="wide" title={words.title} subtitle={words.subtitle} cancelLabel={words.cancelLabel} submitLabel={words.submitLabel}
      isSubmitting={props.busy} isDirty={isDirty} disabledReason={current && !isDirty ? words.unchanged : undefined}
      onMissing={showMissing} error={props.error} onSubmit={submit} onClose={props.onClose}>
      {changes.length > 0 && <SavedChangesNotice changes={changes} />}
      <ContractFields row={row} change={change} isDisabled={props.busy} missingStatus={missingStatus}
        countries={register?.countries ?? []}
        overarching={(register?.overarchingReferences ?? []).filter((reference) => reference !== row.reference.trim())} />
    </FormDrawer>
  );
}

function ProviderDrawer(props: Props) {
  const { t } = useTranslation("dora-register");
  const words = useFormWords(props, !props.base.items[props.index]);
  const { none } = words;
  const code = (kind: IctProvider["codeType"], value: string | null | undefined) =>
    !kind || !(value || isPersonalNumber(kind)) ? none : [t(`codeTypes.${kind}`), value].filter(Boolean).join(" ");
  const { row, change, submit, isDirty, changes } = useDraft<IctProvider>(props, EMPTY_PROVIDER, [
    { key: "person", label: t("fact.provider_person"), show: (row) => row.person ? t(`people.${row.person}`) : none },
    { key: "code", label: t("fact.provider_code"), show: (row) => code(row.codeType, row.code) },
    { key: "latinName", label: t("fact.latin_name"), show: (row) => row.latinName ?? none },
    { key: "country", label: t("fact.provider_country"), show: (row) => row.country ? countryName(row.country) : none },
    { key: "hasParent", label: t("fact.provider_parent"), show: (row) => row.hasParent == null ? none : t(row.hasParent ? "yes" : "no") },
    { key: "parentCode", label: t("parentCode"), show: (row) => code(row.parentCodeType, row.parentCode) },
  ], providerToSave);
  const register = useQuery(doraRegisterQuery(props.access)).data;
  const problem = (kind: IctProvider["codeType"], value: string | null | undefined): string | undefined => {
    if (!value?.trim()) return undefined;
    if (!kind) return t("codeTypeRequired");
    if (tooLong(value)) return words.limit;
    return kind === "lei" && !isLei(value) ? t("wrongLei") : undefined;
  };
  const codeProblem = isPersonalNumber(row.codeType) ? undefined : problem(row.codeType, row.code);
  const parentProblem = row.hasParent ? problem(row.parentCodeType, row.parentCode) : undefined;
  const { showMissing, missingStatus } = useMissingInput<"code" | "latinName" | "parentCode">(
    codeProblem ? ["code", codeProblem] : tooLong(row.latinName) ? ["latinName", words.limit]
      : parentProblem ? ["parentCode", parentProblem] : null,
  );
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
