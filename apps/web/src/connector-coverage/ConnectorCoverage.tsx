import { useTranslation } from "react-i18next";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { Page, PageFailure } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { WorkspacePending } from "../WorkspaceFeedback";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import ConnectorList from "./ConnectorList";
import ConnectorPeek from "./ConnectorPeek";
import { connectorPeekSearch, openedConnectorFromSearch } from "./display";
import FrameworkCounts from "./FrameworkCounts";
import { useConnectorCoverage } from "./useConnectorCoverage";
import { PageUnavailable } from "../routes/ViewUnavailable";

const LIST_SEARCH = "?view=connector-coverage";

export default function ConnectorCoverage({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const accessFailure = useCallback((failure: unknown) => {
    onAccessChange(failure instanceof ApiError ? failure : undefined);
  }, [onAccessChange]);
  const { coverage, loadedAt, status, reload } = useConnectorCoverage(access, accessFailure);
  // Administrators already have the unified 37-tool directory on All connectors; roles without
  // workspace administration (e.g. Compliance Manager) inspect connectors once here.
  const canOpenConnectors = !lacksViewCapability(access, "connectors");

  if (status === "unavailable") {
    return (
      <Page type="overview">
        <PageUnavailable />
      </Page>
    );
  }
  if (!coverage) {
    return status === "error" ? (
      <Page type="overview">
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("connectors.couldNotLoadConnectorCoverage")}
          onRetry={reload}
        />
      </Page>
    ) : <WorkspacePending view="connector-coverage" />;
  }

  const opened = openedConnectorFromSearch(search);
  const selected = opened ? coverage.connectors.find((connector) => connector.provider === opened) : undefined;
  return (
    <Page
      type="overview"
      notice={status === "error" ? (
        <PageFailure
          kind="refresh"
          title={t("connectors.couldNotRefreshConnectorCoverage")}
          loadedAt={loadedAt}
          onRetry={reload}
        />
      ) : undefined}
      overlays={(
        <OverlayPresence value={selected ?? null}>
          {(active) => {
            const activeIndex = coverage.connectors.findIndex((connector) => connector.provider === active.provider);
            const activePrevious = activeIndex > 0 ? coverage.connectors[activeIndex - 1] : undefined;
            const activeNext = activeIndex >= 0 && activeIndex < coverage.connectors.length - 1
              ? coverage.connectors[activeIndex + 1]
              : undefined;
            return (
              <ConnectorPeek
                access={access}
                connector={active}
                hasFrameworks={coverage.frameworks.length > 0}
                onClose={() => onNavigateSearch(LIST_SEARCH, { unwindPeek: true, settled: true })}
                onPrevious={activePrevious ? () => onNavigateSearch(connectorPeekSearch(activePrevious.provider), { replace: true, settled: true }) : undefined}
                onNext={activeNext ? () => onNavigateSearch(connectorPeekSearch(activeNext.provider), { replace: true, settled: true }) : undefined}
                hasNavigation={coverage.connectors.length > 1}
              />
            );
          }}
        </OverlayPresence>
      )}
    >
      <FrameworkCounts frameworks={coverage.frameworks} />
      {!canOpenConnectors && (
        <ConnectorList
          connectors={coverage.connectors}
          hasFrameworks={coverage.frameworks.length > 0}
          opened={selected?.provider}
          onOpen={(provider) => onNavigateSearch(connectorPeekSearch(provider), { replace: selected !== undefined, settled: true })}
        />
      )}
    </Page>
  );
}
