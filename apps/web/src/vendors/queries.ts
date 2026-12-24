import { queryOptions } from "@tanstack/react-query";
import { listAssignmentMembers } from "../assignment-members/transport";
import { ApiError, type WorkspaceAccess } from "../api";
import { memberRoles, vendorSection, type SectionName } from "./sections";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import {
  encodeReviewQuestionAnswers,
  loadVendorQuestionnaireDraft,
  loadVendorReviewQuestions,
  readVendorCatalog,
  readVendorSuggestions,
  type VendorQuestionnaireDraftResponse,
  type VendorReviewQuestionsResponse,
} from "./transport";
import { STALE_TIME } from "../shared/queryTiming";

/** Query keys of the vendor register, all scoped to the signed-in session. */
export const vendorKeys = {
  all: (access: WorkspaceAccess) => ["vendors", ...sessionScopeKey(access)] as const,
  section: (access: WorkspaceAccess, id: string, section: SectionName) =>
    [...vendorKeys.all(access), "section", id, section] as const,
  switcher: (access: WorkspaceAccess, search: string) =>
    [...vendorKeys.all(access), "record-switcher", search] as const,
  catalog: (access: WorkspaceAccess) => [...vendorKeys.all(access), "catalog"] as const,
  suggestions: (access: WorkspaceAccess) => [...vendorKeys.all(access), "suggestions"] as const,
  /** Every conditional-answer reading of one vendor's review questions at a specific vendor revision. */
  reviewQuestionsForRevision: (access: WorkspaceAccess, vendorId: string, vendorRevision: number) =>
    [...vendorKeys.all(access), "review-questions", vendorId, vendorRevision] as const,
  reviewQuestions: (access: WorkspaceAccess, vendorId: string, vendorRevision: number, answersQuery: string) =>
    [...vendorKeys.reviewQuestionsForRevision(access, vendorId, vendorRevision), answersQuery] as const,
  /** Server-saved in-progress review questionnaire draft for one vendor. */
  reviewQuestionnaireDraft: (access: WorkspaceAccess, vendorId: string) =>
    [...vendorKeys.all(access), "review-questionnaire-draft", vendorId] as const,
};

/**
 * The starter vendor catalog. The server bundles it as a file, so it cannot change while the server runs
 * and one read serves every open of the form.
 */
export function catalogQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: vendorKeys.catalog(access),
    queryFn: ({ signal }) => readVendorCatalog(signal),
    staleTime: STALE_TIME.never,
  });
}

/** Vendors the organization seems to use that the register does not hold, and the dismissed ones. */
export function vendorSuggestionsQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: vendorKeys.suggestions(access),
    queryFn: ({ signal }) => readVendorSuggestions(signal),
  });
}

type ReviewQuestionsKey = ReturnType<typeof vendorKeys.reviewQuestions>;

/**
 * Review questions for one vendor revision's stored tier, data shared, and any answered conditional
 * gate questions. While another conditional-answer set is read for the same vendor revision and
 * session, the last loaded set stays as placeholder data; a new vendor revision never reuses an
 * earlier revision's cached questions.
 */
export function vendorReviewQuestionsQuery(
  access: WorkspaceAccess,
  vendorId: string,
  vendorRevision: number,
  gateAnswers: Readonly<Record<string, string>>,
) {
  const answersQuery = encodeReviewQuestionAnswers(gateAnswers);
  const revisionScope = JSON.stringify(vendorKeys.reviewQuestionsForRevision(access, vendorId, vendorRevision));
  return queryOptions<VendorReviewQuestionsResponse, Error, VendorReviewQuestionsResponse, ReviewQuestionsKey>({
    queryKey: vendorKeys.reviewQuestions(access, vendorId, vendorRevision, answersQuery),
    queryFn: ({ signal }) => loadVendorReviewQuestions(vendorId, gateAnswers, signal),
    refetchOnWindowFocus: false,
    placeholderData: (previous, previousQuery) =>
      previousQuery && JSON.stringify(previousQuery.queryKey.slice(0, -1)) === revisionScope
        ? previous
        : undefined,
  });
}

type QuestionnaireDraftKey = ReturnType<typeof vendorKeys.reviewQuestionnaireDraft>;

/** Reads the server-saved in-progress review questionnaire draft for one vendor. */
export function vendorQuestionnaireDraftQuery(access: WorkspaceAccess, vendorId: string) {
  return queryOptions<VendorQuestionnaireDraftResponse, Error, VendorQuestionnaireDraftResponse, QuestionnaireDraftKey>({
    queryKey: vendorKeys.reviewQuestionnaireDraft(access, vendorId),
    queryFn: ({ signal }) => loadVendorQuestionnaireDraft(vendorId, signal),
    staleTime: 0,
    refetchOnMount: "always",
    refetchOnWindowFocus: false,
  });
}

export function vendorSectionQuery(access: WorkspaceAccess, id: string, section: SectionName) {
  return queryOptions({
    queryKey: vendorKeys.section(access, id, section),
    queryFn: ({ signal }) => vendorSection(access, id, section, signal),
  });
}

export function stakeholderQuery(access: WorkspaceAccess, id: string) {
  return queryOptions({
    queryKey: [...vendorKeys.all(access), "stakeholder", id] as const,
    queryFn: async ({ signal }) => {
      const pages = await Promise.all(memberRoles.map(role => listAssignmentMembers({
        workspaceId: access.workspaceId, memberId: access.memberId, prefix: id, role,
      }, signal)));
      if (pages.some(page => !sameMemberScope(access, page.access))) throw new ApiError(403);
      const member = pages.flatMap(page => page.members ?? []).find(person => person.memberId === id);
      return member ? { id, displayName: member.displayName } : null;
    },
  });
}
