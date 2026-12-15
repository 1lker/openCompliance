import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";
import { personOf } from "../people/personRecord";
import { sessionScopeKey } from "../shared/access";
import { isRecord, isTimestamp } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { ANSWER_LISTS, HEADCOUNT_LABELS, PROFILE_STEPS, WORK_MODEL_LABELS } from "./options";

export type ProgramProfile = components["schemas"]["ProgramProfile"];
export type ProgramAnswers = components["schemas"]["ProgramAnswers"];
export type ProfileStep = components["schemas"]["ProfileStep"];

const profilePath = "/api/program/profile";

export const EMPTY_ANSWERS: ProgramAnswers = {
  headcount: null,
  workModel: null,
  markets: [],
  dataKinds: [],
  identityProviders: [],
  cloudProviders: [],
  codeHosts: [],
  hrSystems: [],
  deviceManagement: [],
};

function decodeAnswers(value: unknown): ProgramAnswers {
  if (!isRecord(value)) throw new ControlScopeError("Invalid answers");
  const headcount = value.headcount;
  const workModel = value.workModel;
  if (headcount !== null && !(typeof headcount === "string" && headcount in HEADCOUNT_LABELS)) {
    throw new ControlScopeError("Invalid headcount");
  }
  if (workModel !== null && !(typeof workModel === "string" && workModel in WORK_MODEL_LABELS)) {
    throw new ControlScopeError("Invalid work model");
  }
  const answers = { ...EMPTY_ANSWERS, headcount, workModel } as ProgramAnswers;
  for (const [field, labels] of Object.entries(ANSWER_LISTS)) {
    const list = value[field];
    if (!Array.isArray(list) || !list.every((item) => typeof item === "string" && item in labels)) {
      throw new ControlScopeError(`Invalid ${field}`);
    }
    (answers as Record<string, unknown>)[field] = list;
  }
  return answers;
}

function decodeProfile(value: unknown): ProgramProfile | null {
  if (value === null) return null;
  if (!isRecord(value) || !isTimestamp(value.updatedAt) || !Number.isSafeInteger(value.revision)
    || (value.revision as number) < 1 || !Array.isArray(value.completedSteps)
    || !value.completedSteps.every((step) => (PROFILE_STEPS as readonly unknown[]).includes(step))) {
    throw new ControlScopeError("Invalid program profile");
  }
  const author = value.updatedBy;
  const updatedBy = isRecord(author) && typeof author.id === "string" ? personOf(author, author.id) : undefined;
  if (!updatedBy) throw new ControlScopeError("Invalid program profile");
  return {
    revision: value.revision as number,
    answers: decodeAnswers(value.answers),
    completedSteps: value.completedSteps as ProfileStep[],
    updatedBy,
    updatedAt: value.updatedAt,
  };
}

/** The workspace's program profile, or `null` while it was never started. */
export async function readProgramProfile(access: WorkspaceAccess, signal: AbortSignal): Promise<ProgramProfile | null> {
  const { payload, status } = await requestControlResponse(profilePath, access, { signal });
  if (status !== 200 || !("profile" in payload)) throw new ControlScopeError("Invalid program profile");
  return decodeProfile(payload.profile);
}

/**
 * Saves the answers `step` asks and marks it done. `expectedRevision` is the revision the page last read (0 before
 * the first save); a save over a newer one is refused with `409 revision_changed`.
 */
export async function saveProgramProfile(
  access: WorkspaceAccess, expectedRevision: number, step: ProfileStep, answers: ProgramAnswers, signal: AbortSignal,
): Promise<ProgramProfile> {
  const { payload, status } = await requestControlResponse(profilePath, access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, expectedRevision, step, answers }),
    signal,
  });
  const profile = status === 200 ? decodeProfile(payload.profile) : null;
  if (!profile) throw new ControlScopeError("Invalid program profile");
  return profile;
}

export const programProfileKeys = {
  read: (access: WorkspaceAccess) => ["program-profile", ...sessionScopeKey(access)] as const,
};

export function programProfileQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: programProfileKeys.read(access),
    queryFn: ({ signal }) => readProgramProfile(access, withRequestTimeout(signal)),
  });
}

/** The first step not saved yet, or `undefined` once every saving step is done. */
export function firstOpenStep(profile: ProgramProfile | null): ProfileStep | undefined {
  return PROFILE_STEPS.find((step) => !profile?.completedSteps.includes(step));
}
