import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState as AstryxEmptyState } from "@astryxdesign/core/EmptyState";
import { useMemo } from "react";
import type { WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { EmptyState, PageFailure, Region } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import type { RepositoryDecision, RepositoryScope } from "./repositories";
import RepositoryDecisionDrawer from "./RepositoryDecisionDrawer";
import RepositoryRows from "./RepositoryRows";
import type { RepositoryResults } from "./SettingsTests";
import type { Repositories } from "./useRepositories";

const decisionToasts: Record<RepositoryDecision, string> = {
  get selected() { return connectorText("providers.github.repositorySelected2"); },
  get out_of_scope() { return connectorText("providers.github.repositoryMarkedOutOfScope2"); },
};

/** The decision side panel, mounted in the page's `overlays` slot so region dividers ignore it. */
export function GitHubRepositoryDecisionOverlay({
  scope,
  repositories,
  repositoryId,
  repositoriesHeading,
  onAccessFailure,
  onClose,
}: {
  scope: RepositoryScope;
  repositories: Repositories;
  repositoryId: string | undefined;
  repositoriesHeading: string;
  onAccessFailure: (failure: unknown) => boolean;
  onClose: () => void;
}) {
  const toast = useActionToast();
  const access = useMemo<WorkspaceAccess>(
    () => ({ workspaceId: scope.workspaceId, memberId: scope.memberId, role: "operator" }),
    [scope.workspaceId, scope.memberId],
  );
  const report = repositories.state.kind === "ready" ? repositories.state.report : undefined;
  const target = repositoryId ? report?.repositories.find((repository) => repository.repositoryId === repositoryId) : undefined;
  const targetChange = repositoryId ? report?.notCovered.find((item) => item.repositoryId === repositoryId) : undefined;

  if (!target) return null;

  function decided(decision: RepositoryDecision) {
    onClose();
    toast.done(decisionToasts[decision]);
    // The row that opened the panel may have left its list; the heading takes focus so it is not lost.
    requestAnimationFrame(() => {
      if (document.activeElement === null || document.activeElement === document.body) {
        document.getElementById(repositoriesHeading)?.focus();
      }
    });
  }

  return (
    <RepositoryDecisionDrawer
      key={target.repositoryId}
      repository={target}
      change={targetChange}
      access={access}
      onAccessError={onAccessFailure}
      onDecide={repositories.decide}
      onDecided={decided}
      onClose={onClose}
    />
  );
}

/**
 * The repositories the installation reached at the last verification, each in one row with its decision, coverage and
 * tests. The ones that wait for a decision come first. A decision is made, and tests are read, in a side panel.
 */
export default function GitHubRepositories({
  repositories,
  headingId,
  disconnected = false,
  results,
  isReadingResults,
  onSelectRepository,
  onOpenTests,
}: {
  repositories: Repositories;
  headingId: string;
  disconnected?: boolean;
  /** The selected repositories with their settings tests. */
  results: readonly RepositoryResults[];
  isReadingResults: boolean;
  onSelectRepository: (repositoryId: string) => void;
  onOpenTests: (repositoryId: string) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const { state, verifying, reload, verify } = repositories;
  const report = state.kind === "ready" ? state.report : undefined;

  const verifyButton = (
    <Button
      label={t("providers.github.verifyRepositories")}
      variant="secondary"
      isLoading={verifying}
      isDisabled={disconnected || state.kind === "unavailable"}
      onClick={() => void verify()}
    />
  );

  return (
    <Region
      title={t("providers.common.repositories")}
      headingId={headingId}
      isFocusTarget
      meta={report
        ? (report.lastVerifiedAt
          ? <>{t("providers.github.lastVerified")} <DateText value={report.lastVerifiedAt} withTime /></>
          : t("providers.github.notVerifiedYet"))
        : undefined}
      actions={verifyButton}
    >
      {state.kind === "loading" && <RegionSkeleton label={t("providers.github.loadingRepositories")} />}
      {state.kind === "error" && (
        <PageFailure kind="load" title={t("providers.github.couldNotLoadRepositories")} onRetry={reload} />
      )}
      {state.kind === "unavailable" && (
        <AstryxEmptyState isCompact headingLevel={3} title={t("providers.github.githubConnectionRequired")}
          description={t("providers.github.configureAGitHubAppInstallationOnThisServer")} />
      )}
      {report && (report.repositories.length > 0
        ? (
          <RepositoryRows repositories={report.repositories} notCovered={report.notCovered} results={results} isReadingResults={isReadingResults}
            onDecide={onSelectRepository} onOpenTests={onOpenTests} />
        ) : (
          <EmptyState variant="first-use" placement="region" hint={t("providers.github.verifyRepositoriesToListWhatTheGitHubApp")}>
            {t("providers.github.noRepositoriesListed")}
          </EmptyState>
        ))}
    </Region>
  );
}
