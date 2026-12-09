import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { encodeReviewQuestionAnswers, loadVendorReviewQuestions, readVendorCatalog } from "./transport";

/** Query keys of the vendor register, all scoped to the signed-in session. */
export const vendorKeys = {
  all: (access: WorkspaceAccess) => ["vendors", ...sessionScopeKey(access)] as const,
  catalog: (access: WorkspaceAccess) => [...vendorKeys.all(access), "catalog"] as const,
  reviewQuestions: (access: WorkspaceAccess, vendorId: string, answersQuery: string) =>
    [...vendorKeys.all(access), "review-questions", vendorId, answersQuery] as const,
};

/**
 * The starter vendor catalog. The server bundles it as a file, so it cannot change while the server runs
 * and one read serves every open of the form.
 */
export function catalogQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: vendorKeys.catalog(access),
    queryFn: ({ signal }) => readVendorCatalog(signal),
    staleTime: Number.POSITIVE_INFINITY,
  });
}

/** Review questions for one vendor's stored tier, data shared, and any answered conditional gate questions. */
export function vendorReviewQuestionsQuery(
  access: WorkspaceAccess,
  vendorId: string,
  gateAnswers: Readonly<Record<string, string>>,
) {
  const answersQuery = encodeReviewQuestionAnswers(gateAnswers);
  return queryOptions({
    queryKey: vendorKeys.reviewQuestions(access, vendorId, answersQuery),
    queryFn: ({ signal }) => loadVendorReviewQuestions(vendorId, gateAnswers, signal),
  });
}
