import type { DoraEntity, DoraFunction, DoraGroupUnit, DoraRegister, GroupPlace, IctContract, IctProvider, IctSubcontractor } from "./transport";

/** Every value a field takes, checked against the API's own list by the type. */
function every<T extends string>(values: Record<T, true>): readonly T[] {
  return Object.keys(values) as T[];
}

export const arrangements = every<IctContract["arrangement"]>({ standalone: true, overarching: true, subsequent: true });
export const endReasons = every<NonNullable<IctContract["endReason"]>>({
  not_renewed: true, provider_breach: true, impediments: true, data_weaknesses: true, authority_request: true, other: true,
});
export const sensitivities = every<NonNullable<IctContract["sensitivity"]>>({ low: true, medium: true, high: true });
export const reliances = every<NonNullable<IctContract["reliance"]>>({ not_significant: true, low: true, material: true, full: true });
export const substitutabilities = every<NonNullable<IctContract["substitutability"]>>({
  not_substitutable: true, highly_complex: true, medium_complexity: true, easy: true,
});
export const barriers = every<NonNullable<IctContract["substitutionBarrier"]>>({ no_alternatives: true, migration: true, both: true });
export const reintegrations = every<NonNullable<IctContract["reintegration"]>>({ easy: true, difficult: true, highly_complex: true });
export const impacts = every<NonNullable<DoraFunction["impact"]>>({ low: true, medium: true, high: true, not_assessed: true });
/** Yes, no, or that nobody assessed it, which the register takes as an answer. */
export const assessments = every<NonNullable<DoraFunction["criticality"]> & NonNullable<IctContract["alternatives"]>>({ yes: true, no: true, not_assessed: true });
export const people = every<NonNullable<IctProvider["person"]>>({ legal: true, individual: true });
/** A company has an LEI or an EUID; the others identify an individual. */
export const codeTypes = every<NonNullable<IctProvider["codeType"]>>({ lei: true, euid: true, crn: true, vat: true, pnr: true, nin: true });
export const companyCodeTypes = codeTypes.slice(0, 2);
/** A passport or national number: the register keeps its type and never the number. */
export const isPersonalNumber = (kind: IctProvider["codeType"]) => kind === "pnr" || kind === "nin";
export const entityKinds = every<NonNullable<DoraEntity["kind"]>>({
  credit_institution: true, payment_institution: true, account_information_service_provider: true,
  electronic_money_institution: true, investment_firm: true, crypto_asset_service_provider: true,
  asset_referenced_token_issuer: true, central_securities_depository: true, central_counterparty: true,
  trading_venue: true, trade_repository: true, alternative_investment_fund_manager: true, management_company: true,
  data_reporting_service_provider: true, insurance_undertaking: true, insurance_intermediary: true,
  occupational_retirement_institution: true, credit_rating_agency: true, critical_benchmark_administrator: true,
  crowdfunding_service_provider: true, securitisation_repository: true, other: true,
});
export const services = every<IctContract["services"][number]>({
  S01: true, S02: true, S03: true, S04: true, S05: true, S06: true, S07: true, S08: true, S09: true, S10: true,
  S11: true, S12: true, S13: true, S14: true, S15: true, S16: true, S17: true, S18: true, S19: true,
});

/** What a company of the group can be beside a financial entity. */
export const nonFinancialKinds = every<Exclude<NonNullable<DoraGroupUnit["kind"]>, NonNullable<DoraEntity["kind"]>>>({
  intra_group_provider: true, non_financial_other: true,
});

/** The longest notice the server takes: ten years in days. */
export const NOTICE_DAYS_MAX = 3650;
/** The longest recovery objective the server takes: ten years in hours. */
export const RECOVERY_HOURS_MAX = 87_600;
/** Characters the official table takes for the reasons of a criticality. */
export const REASONS_MAX = 300;
/** The largest yearly cost the server takes. */
export const COST_MAX = 9_000_000_000_000_000;

export const EMPTY_CONTRACT: IctContract = {
  reference: "", arrangement: "standalone", overarchingReference: null, services: [], startsOn: null, isOpenEnded: false,
  endsOn: null, endReason: null, currency: null, annualCost: null, functions: [], supportsCritical: null, noticeDays: null,
  providerNoticeDays: null, governingLaw: null, serviceCountries: [], storesData: null, storageCountries: [],
  processesData: null, processingCountries: [], sensitivity: null, reliance: null, substitutability: null, substitutionBarrier: null,
  isAudited: null, lastAuditOn: null, hasExitPlan: null, reintegration: null, impact: null, alternatives: null, alternativeProvider: null,
  hasSubcontractors: null, signedBy: null, users: [], linkedContracts: [],
};

export const EMPTY_FUNCTION: DoraFunction = {
  number: null, name: "", isSupport: false, activity: null, criticality: null, reasons: null, assessedOn: null,
  recoveryTimeHours: null, recoveryPointHours: null, impact: null, company: null,
};

export const EMPTY_UNIT: DoraGroupUnit = {
  number: null, name: "", isBranch: false, code: null, country: null, kind: null, place: { isUltimateParent: false, parent: null },
  currency: null, totalAssets: null,
};

export const EMPTY_PROVIDER: IctProvider = {
  person: null, codeType: null, code: null, latinName: null, country: null, hasParent: null, parentCodeType: null,
  parentCode: null, parentName: null, parentLatinName: null, parentCountry: null,
};

export const EMPTY_SUBCONTRACTOR: IctSubcontractor = { name: "", provider: EMPTY_PROVIDER, contracts: [], services: [], servesVendor: true, recipients: [] };

const LEI_FORM = /^[0-9A-Z]{20}$/;

/** Whether the code has the form and the check digits of a legal entity identifier (ISO 17442). */
export function isLei(value: string): boolean {
  const code = value.trim().toUpperCase();
  if (!LEI_FORM.test(code)) return false;
  let rest = 0;
  for (const digit of [...code].map((character) => parseInt(character, 36)).join("")) rest = (rest * 10 + Number(digit)) % 97;
  return rest === 1;
}

/** Whether every letter of the name is Latin, so the register needs no second name. */
export function isLatin(name: string): boolean {
  return [...name].every((character) => !/\p{L}/u.test(character) || /\p{Script=Latin}/u.test(character));
}

/** A function as the register's tables number it, in a group with its company. Two may have the same name. */
export const functionLabel = ({ number, name, company }: DoraFunction, companies: readonly Company[]) =>
  [`F${number}`, name, ...(companies.length > 1 ? companies.filter((entry) => entry.number === company).map((entry) => entry.name) : [])].join(" · ");

/** The number that stands for the entity that keeps the register. */
export const MAINTAINER = 0;

export type Company = { number: number; name: string; place: GroupPlace };

/** The companies of the register, the entity that keeps it first. Only it, where nobody recorded a group. */
export function companiesOf({ entity, group }: DoraRegister, unnamed: string): Company[] {
  return [
    { number: MAINTAINER, name: entity.name ?? unnamed, place: entity.place },
    ...group.flatMap(({ unit }) => unit.isBranch ? [] : [{ number: unit.number!, name: unit.name, place: unit.place }]),
  ];
}

/** The companies that can be above `number`: the others, without those it is above itself. */
export function possibleParents(number: number | null, companies: readonly Company[]): Company[] {
  const below = new Set(number === null ? [] : [number]);
  // Those under one already found, until no more come: the list holds no circle.
  for (let found = 0; found !== below.size;) {
    found = below.size;
    for (const company of companies) if (company.place.parent != null && below.has(company.place.parent)) below.add(company.number);
  }
  return companies.filter((company) => !below.has(company.number));
}

/** Whether the register asks for the company's total assets: only a financial entity has to state them. */
export const statesAssets = ({ isBranch, kind }: DoraGroupUnit) => !isBranch && !nonFinancialKinds.some((value) => value === kind);

export function unitToSave(row: DoraGroupUnit): DoraGroupUnit {
  const hasAssets = statesAssets(row);
  return {
    ...row,
    name: row.name.trim(),
    code: row.code?.trim() || null,
    kind: row.isBranch ? null : row.kind,
    place: row.isBranch ? { isUltimateParent: false, parent: row.place.parent } : row.place,
    currency: hasAssets ? row.currency : null,
    totalAssets: hasAssets ? row.totalAssets : null,
  };
}

/** Whether somebody assessed if the function is critical: only then is there a date and a reason. */
export const isAssessed = ({ criticality }: DoraFunction) => criticality === "yes" || criticality === "no";

export function functionToSave(row: DoraFunction): DoraFunction {
  const trimmed = (value: string | null | undefined) => value?.trim() || null;
  return {
    ...row,
    name: row.name.trim(),
    activity: row.isSupport ? null : trimmed(row.activity),
    reasons: isAssessed(row) ? trimmed(row.reasons) : null,
    assessedOn: isAssessed(row) ? row.assessedOn : null,
  };
}

/** Whether the contract supports a critical or important function: its functions say so, or its own answer while it names none. */
export function isCriticalContract(contract: IctContract, functions: readonly DoraFunction[]): boolean {
  if (contract.functions.length === 0) return contract.supportsCritical === true;
  return functions.some(({ number, criticality }) => criticality === "yes" && number != null && contract.functions.includes(number));
}

/** Whether the register asks why the provider is hard to substitute. */
export const isHardToSubstitute = ({ substitutability }: IctContract) =>
  substitutability === "not_substitutable" || substitutability === "highly_complex";

/** Whether the provider processes data. A contract saved before the form asked has countries only. */
export const processesData = (contract: IctContract): boolean | null =>
  contract.processesData ?? (contract.processingCountries.length > 0 ? true : null);

/**
 * The contract without the facts its answers leave no place for. Where it names its functions, it keeps those that only
 * a critical function needs: another function's assessment must not delete them unseen. A provider of the same group is
 * asked for its subcontractors whatever it supports, so `keepsSubcontractors` leaves that answer.
 */
export function contractToSave(contract: IctContract, keepsSubcontractors: boolean): IctContract {
  const isCritical = contract.functions.length > 0 || contract.supportsCritical === true;
  const stores = isCritical && contract.storesData === true;
  return {
    ...contract,
    overarchingReference: contract.arrangement === "subsequent" ? contract.overarchingReference : null,
    endsOn: contract.isOpenEnded ? null : contract.endsOn,
    endReason: contract.isOpenEnded || !contract.endsOn ? null : contract.endReason,
    supportsCritical: contract.functions.length > 0 ? null : contract.supportsCritical,
    substitutionBarrier: isHardToSubstitute(contract) ? contract.substitutionBarrier : null,
    lastAuditOn: contract.isAudited ? contract.lastAuditOn : null,
    alternativeProvider: contract.alternatives === "yes" ? contract.alternativeProvider : null,
    ...(!isCritical && {
      noticeDays: null, providerNoticeDays: null, governingLaw: null, serviceCountries: [], storesData: null,
      processesData: null, processingCountries: [], reliance: null, substitutability: null, substitutionBarrier: null, isAudited: null, lastAuditOn: null,
      hasExitPlan: null, reintegration: null, impact: null, alternatives: null, alternativeProvider: null,
    }),
    ...(!isCritical && !keepsSubcontractors && { hasSubcontractors: null }),
    ...(!stores && { storageCountries: [], sensitivity: null }),
    ...(isCritical && { processesData: processesData(contract) }),
    ...(!processesData(contract) && { processingCountries: [] }),
  };
}

export function providerToSave(provider: IctProvider): IctProvider {
  const hasParent = provider.hasParent === true;
  return {
    ...provider,
    code: isPersonalNumber(provider.codeType) ? null : provider.code,
    codeType: provider.code?.trim() || isPersonalNumber(provider.codeType) ? provider.codeType : null,
    parentCode: hasParent ? provider.parentCode : null,
    parentCodeType: hasParent && provider.parentCode?.trim() ? provider.parentCodeType : null,
    parentName: hasParent ? provider.parentName : null,
    parentLatinName: hasParent ? provider.parentLatinName : null,
    parentCountry: hasParent ? provider.parentCountry : null,
  };
}

export const subcontractorToSave = (row: IctSubcontractor): IctSubcontractor =>
  ({ ...row, name: row.name.trim(), provider: providerToSave(row.provider) });

/** The subcontractors that `name` can serve: the others, without those that serve it, directly or through one another. */
export function possibleRecipients(name: string | undefined, all: readonly IctSubcontractor[]): string[] {
  const servedBy = new Map(all.map((row) => [row.name, row.recipients]));
  const ofName = new Set(name === undefined ? [] : [name]);
  // Those that serve one already found, until no more come: the list holds no circle.
  for (let found = 0; found !== ofName.size;) {
    found = ofName.size;
    for (const [other, recipients] of servedBy) if (recipients.some((recipient) => ofName.has(recipient))) ofName.add(other);
  }
  return all.map((row) => row.name).filter((other) => !ofName.has(other));
}

/** The list with one row renamed, so that the subcontractors that serve it still name it. */
export const withRecipientRenamed = (rows: readonly IctSubcontractor[], from: string, to: string): IctSubcontractor[] =>
  rows.map((row) => ({ ...row, recipients: row.recipients.map((name) => name === from ? to : name) }));
