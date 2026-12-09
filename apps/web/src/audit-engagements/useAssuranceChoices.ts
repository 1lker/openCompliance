import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { listPacks, type PackSummary } from "../framework-packs/transport";
import { withRequestTimeout } from "../shared/timeouts";
import { assuranceChoiceKeys } from "./queries";

/** One register's choices: loaded on its own, so a slow or failed register leaves the others usable. */
export type RegisterChoices<T> = {
  status: "loading" | "ready" | "error";
  items: T[];
};

type Choices = {
  packs: RegisterChoices<PackSummary>;
};

const recordedPacks = (items: PackSummary[]) => items.filter((pack) => pack.recorded !== null);

/**
 * Framework packs recorded in the workspace that the operator can name on a new engagement.
 */
export function useAssuranceChoices(access: WorkspaceAccess): Choices {
  const packs = useQuery({
    queryKey: assuranceChoiceKeys.frameworkPacks(access),
    queryFn: ({ signal }) => listPacks(access, withRequestTimeout(signal)),
    select: recordedPacks,
  });

  return {
    packs: {
      status: packs.data ? "ready" : packs.isError ? "error" : "loading",
      items: packs.data ?? [],
    },
  };
}
