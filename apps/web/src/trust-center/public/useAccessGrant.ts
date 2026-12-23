import { useTranslation } from "react-i18next";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useState } from "react";
import { isTransientFailure } from "../../data/queryClient";
import { ApiError } from "../../shared/apiError";
import { missingCharacters } from "../../pdf-characters/missingCharacters";
import { acceptAccessTerms, loadAccessGrant } from "./transport";
import type { PublicAccessGrant } from "./types";

/** View state of the page an access link opens. */
export type AccessGrantState =
  | { kind: "loading" }
  | { kind: "not_found" }
  | { kind: "ended"; reason: "revoked" | "expired" }
  | { kind: "error"; retry: () => void; isFetching: boolean }
  | {
    kind: "ready";
    grant: PublicAccessGrant;
    accept: (input: { name: string; ndaVersion: number }) => void;
    isAccepting: boolean;
    acceptError: string;
  };

export const accessGrantKeys = {
  grant: (slug: string, token: string) => ["public-trust-center-access", slug, token] as const,
};

function endedReason(error: unknown): "revoked" | "expired" | null {
  if (!(error instanceof ApiError) || error.status !== 410) return null;
  return error.code === "trust_center_access_revoked" ? "revoked" : "expired";
}

/** Loads what an access link opens and records the acceptance of its confidentiality terms. */
export function useAccessGrant(slug: string, token: string): AccessGrantState {
  const { t } = useTranslation("trust-center");
  const queryClient = useQueryClient();
  const key = accessGrantKeys.grant(slug, token);
  const [acceptError, setAcceptError] = useState("");
  const query = useQuery({
    queryKey: key,
    queryFn: ({ signal }) => loadAccessGrant(slug, token, signal),
    enabled: slug !== "" && token !== "",
    retry: (failureCount, error) => failureCount < 1 && isTransientFailure(error),
  });
  const mutation = useMutation({
    mutationFn: (input: { name: string; ndaVersion: number }) => acceptAccessTerms(slug, token, input),
    onSuccess: (grant) => {
      setAcceptError("");
      queryClient.setQueryData(key, grant);
    },
    onError: (error) => {
      if (endedReason(error) || (error instanceof ApiError && error.status === 409)) {
        void queryClient.invalidateQueries({ queryKey: key, exact: true });
      }
      const characters = missingCharacters(error);
      setAcceptError(characters ? t("grant.nameCharacters", { characters }) : t("grant.error"));
    },
  });
  const { refetch } = query;
  const retry = useCallback(() => {
    void refetch();
  }, [refetch]);

  if (slug === "" || token === "") return { kind: "not_found" };
  const reason = endedReason(query.error);
  if (reason) return { kind: "ended", reason };
  if (query.error instanceof ApiError && query.error.status === 404) return { kind: "not_found" };
  if (query.data) {
    return {
      kind: "ready",
      grant: query.data,
      accept: (input) => mutation.mutate(input),
      isAccepting: mutation.isPending,
      acceptError,
    };
  }
  if (query.isError) return { kind: "error", retry, isFetching: query.isFetching };
  return { kind: "loading" };
}
