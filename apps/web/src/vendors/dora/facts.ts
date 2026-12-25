import type { DoraEntity, IctContract, IctProvider } from "./transport";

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

/** The longest notice the server takes: ten years in days. */
export const NOTICE_DAYS_MAX = 3650;
/** The largest yearly cost the server takes. */
export const COST_MAX = 9_000_000_000_000_000;

export const EMPTY_CONTRACT: IctContract = {
  reference: "", arrangement: "standalone", overarchingReference: null, services: [], startsOn: null, isOpenEnded: false,
  endsOn: null, endReason: null, currency: null, annualCost: null, supportsCritical: null, noticeDays: null,
  providerNoticeDays: null, governingLaw: null, serviceCountries: [], storesData: null, storageCountries: [],
  processingCountries: [], sensitivity: null, reliance: null,
};

export const EMPTY_PROVIDER: IctProvider = {
  person: null, codeType: null, code: null, latinName: null, country: null, hasParent: null, parentCodeType: null,
  parentCode: null,
};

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

/** The contract without the facts its answers leave no place for, so that nothing the form hides is saved. */
export function contractToSave(contract: IctContract): IctContract {
  const isCritical = contract.supportsCritical === true;
  const stores = isCritical && contract.storesData === true;
  return {
    ...contract,
    overarchingReference: contract.arrangement === "subsequent" ? contract.overarchingReference : null,
    endsOn: contract.isOpenEnded ? null : contract.endsOn,
    endReason: contract.isOpenEnded || !contract.endsOn ? null : contract.endReason,
    ...(!isCritical && {
      noticeDays: null, providerNoticeDays: null, governingLaw: null, serviceCountries: [], storesData: null,
      processingCountries: [], reliance: null,
    }),
    ...(!stores && { storageCountries: [], sensitivity: null }),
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
  };
}
