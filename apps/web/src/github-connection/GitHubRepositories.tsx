import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState as AstryxEmptyState } from "@astryxdesign/core/EmptyState";
import { Text } from "@astryxdesign/core/Text";
import { useMemo } from "react";
import type { WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { EmptyState, PageFailure, Region } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import type { NotCovered, Repository, RepositoryDecision, RepositoryReport, RepositoryScope } from "./repositories";
import RepositoryDecisionDrawer from "./RepositoryDecisionDrawer";
import { NotCoveredTable, RepositoryTable } from "./RepositoryTables";
import type { Repositories } from "./useRepositories";

const decisionToasts: Record<RepositoryDecision, string> = {
  get selected() { return connectorText("providers.github.repositorySelected2"); },
  get out_of_scope() { return connectorText("providers.github.repositoryMarkedOutOfScope2"); },
};

function plural(count: number) {
  return connectorText("providers.common.repositoryCount", { count: count, amount: formatCount(count) });
}

function Listing({ report, onDecide }: { report: RepositoryReport; onDecide: (repository: Repository) => void }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const { repositories } = report;
  return repositories.length > 0
    ? <RepositoryTable repositories={repositories} onDecide={onDecide} />
    : (
      <EmptyState
        variant="first-use"
        placement="region"
        hint={tProvider("providers.github.verifyRepositoriesToListWhatTheGitHubApp")}
      >
        {tProvider("providers.github.noRepositoriesListed")}
      </EmptyState>
    );
}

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
 * The Repositories and Not covered sections of the GitHub connection: what the installation reached at the last
 * verification with each decision, and what still needs one. A decision is made in a side panel.
 */
export default function GitHubRepositories({
  repositories,
  headingId,
  disconnected = false,
  onSelectRepository,
}: {
  repositories: Repositories;
  headingId: string;
  disconnected?: boolean;
  onSelectRepository: (repositoryId: string) => void;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const { state, verifying, reload, verify } = repositories;
  const report = state.kind === "ready" ? state.report : undefined;

  const verifyButton = (
    <Button
      label={tProvider("providers.github.verifyRepositories")}
      variant="secondary"
      isLoading={verifying}
      isDisabled={disconnected || state.kind === "unavailable"}
      onClick={() => void verify()}
    />
  );

  return (
    <>
      <Region
        title={tProvider("providers.common.repositories")}
        headingId={headingId}
        isFocusTarget
        meta={report
          ? (report.lastVerifiedAt
            ? <>{tProvider("providers.github.lastVerified")} <DateText value={report.lastVerifiedAt} withTime /></>
            : tProvider("providers.github.notVerifiedYet"))
          : undefined}
        description={report
          ? tProvider("providers.github.ofSelectedRepositoriesComplete", { v0: report.rollUp.complete, v1: report.rollUp.selected })
          : undefined}
        actions={verifyButton}
      >
        {state.kind === "loading" && <RegionSkeleton label={tProvider("providers.github.loadingRepositories")} />}
        {state.kind === "error" && (
          <PageFailure kind="load" title={tProvider("providers.github.couldNotLoadRepositories")} onRetry={reload} />
        )}
        {state.kind === "unavailable" && (
          <AstryxEmptyState isCompact headingLevel={3} title={tProvider("providers.github.githubConnectionRequired")}
            description={tProvider("providers.github.configureAGitHubAppInstallationOnThisServer")} />
        )}
        {report && (
          <Listing report={report} onDecide={(repository) => onSelectRepository(repository.repositoryId)} />
        )}
      </Region>
      {report && (report.repositories.length > 0 || report.notCovered.length > 0) && (
        <Region title={tProvider("providers.github.notCovered")} meta={plural(report.notCovered.length)}>
          {report.notCovered.length > 0
            ? <NotCoveredTable items={report.notCovered} onDecide={(item: NotCovered) => onSelectRepository(item.repositoryId)} />
            : <Text as="p" color="secondary">{tProvider("providers.github.everyRepositoryTheInstallationReachesIsSelectedOr")}</Text>}
        </Region>
      )}
    </>
  );
}
