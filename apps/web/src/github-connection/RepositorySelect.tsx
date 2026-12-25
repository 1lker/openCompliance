import { useTranslation } from "react-i18next";
import { Selector } from "@astryxdesign/core/Selector";
import type { RepositoriesState } from "./useRepositories";

export type SelectedRepository = { repositoryId: string; fullName: string };

/** The repositories a pull request or a window can be collected from: the ones with a selected decision. */
export function selectedRepositories(state: RepositoriesState): SelectedRepository[] {
  if (state.kind !== "ready") return [];
  return state.report.repositories
    .filter((repository) => repository.decision === "selected")
    .map(({ repositoryId, fullName }) => ({ repositoryId, fullName }));
}

/**
 * The repository a request names. With several selected the operator chooses one; with exactly one the request
 * names it; with none it names nothing and the server falls back to the deployment's configured repository.
 */
export function repositoryTarget(selected: SelectedRepository[], chosen: string): string | undefined {
  if (selected.length > 1) return selected.some((repository) => repository.repositoryId === chosen) ? chosen : undefined;
  return selected[0]?.repositoryId;
}

/** Asks which selected repository to use, and only when there is more than one to choose from. */
export function RepositorySelect({ selected, value, onChange, isDisabled, error }: {
  selected: SelectedRepository[];
  value: string;
  onChange: (repositoryId: string) => void;
  isDisabled?: boolean;
  /** What is wrong with the choice, once the form was sent. */
  error?: string;
}) {
  const { t } = useTranslation("evidence-connectors");
  if (selected.length < 2) return null;
  return (
    <Selector
      label={t("providers.common.repository")}
      value={selected.some((repository) => repository.repositoryId === value) ? value : undefined}
      options={selected.map((repository) => ({ value: repository.repositoryId, label: repository.fullName }))}
      onChange={onChange}
      isRequired
      isDisabled={isDisabled}
      status={error ? { type: "error", message: error } : undefined}
    />
  );
}
