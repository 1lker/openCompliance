import { personOf } from "../people/personRecord";
import { isProgramRecordId } from "../program-scope/transport";
import { decodeRiskAcceptance, decodeRiskOwnerAcceptance } from "../risk-register/acceptance";
import { riskLevels, treatmentStrategies } from "../risk-register/transport";
import { isRecord, isTrimmedText, isValidId } from "../shared/decoders";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import type { SelectedRisk } from "./types";

function invalid(): Error {
  return new Error("Invalid audit engagement detail");
}

function text(value: unknown, max: number): string {
  if (isTrimmedText(value, max)) return value;
  throw invalid();
}

function level(value: unknown): SelectedRisk["likelihood"] {
  if (value === undefined || value === null) return null;
  if (typeof value === "string" && Object.hasOwn(riskLevels, value)) return value as NonNullable<SelectedRisk["likelihood"]>;
  throw invalid();
}

function treatment(value: unknown): SelectedRisk["treatment"] {
  if (value === undefined || value === null) return null;
  if (isRecord(value) && typeof value.strategy === "string" && Object.hasOwn(treatmentStrategies, value.strategy)) {
    return { strategy: value.strategy as NonNullable<SelectedRisk["treatment"]>["strategy"], rationale: text(value.rationale, TEXT_MAX) };
  }
  throw invalid();
}

function decodeSelectedRisk(value: unknown): SelectedRisk {
  if (!isRecord(value)) throw invalid();
  const { id, title, riskStatement, revision, ownerMemberId } = value;
  if (!isProgramRecordId(id) || typeof revision !== "number" || !Number.isInteger(revision)
    || revision < 1 || revision > 2147483647 || !isValidId(ownerMemberId)) throw invalid();
  const owner = personOf(value.owner, ownerMemberId);
  if (owner === undefined) throw invalid();
  let acceptance: SelectedRisk["acceptance"];
  let ownerAcceptance: SelectedRisk["ownerAcceptance"];
  try {
    acceptance = decodeRiskAcceptance(value.acceptance, revision);
    ownerAcceptance = decodeRiskOwnerAcceptance(value.ownerAcceptance, revision);
  } catch {
    throw invalid();
  }
  return {
    id, title: text(title, TITLE_MAX), riskStatement: text(riskStatement, TEXT_MAX), revision, ownerMemberId,
    ...(owner ? { owner } : {}),
    likelihood: level(value.likelihood), impact: level(value.impact), treatment: treatment(value.treatment),
    acceptance, ownerAcceptance,
  };
}

/**
 * The risks an engagement selected, read-only. A detail from before engagements selected risks sends none, and an
 * engagement with none leaves the field out: both read as no risks.
 */
export function decodeSelectedRisks(value: unknown): SelectedRisk[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) throw invalid();
  const risks = value.map(decodeSelectedRisk);
  if (new Set(risks.map(({ id }) => id)).size !== risks.length) throw invalid();
  return risks;
}
