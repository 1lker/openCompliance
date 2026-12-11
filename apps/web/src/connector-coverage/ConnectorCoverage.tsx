import { Button } from "@astryxdesign/core/Button";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { Page, PageFailure } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { WorkspacePending } from "../WorkspaceFeedback";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import ConnectorList from "./ConnectorList";
import ConnectorPeek from "./ConnectorPeek";
import { connectorPeekSearch, openedConnectorFromSearch } from "./display";
import FrameworkCounts from "./FrameworkCounts";
import { useConnectorCoverage } from "./useConnectorCoverage";

const LIST_SEARCH = "?view=connector-coverage";
const PAGE_DESCRIPTION = "What each connector would test and which of your framework requirements that covers.";

export default function ConnectorCoverage({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const accessFailure = useCallback((failure: unknown) => {
    onAccessChange(failure instanceof ApiError ? failure : undefined);
  }, [onAccessChange]);
  const { coverage, loadedAt, status, reload } = useConnectorCoverage(access, accessFailure);

  if (status === "unavailable") {
    return (
      <Page type="overview" description={PAGE_DESCRIPTION}>
        <PageFailure
          kind="denied"
          headingLevel={2}
          title="Connector coverage unavailable"
          action={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }
  if (!coverage) {
    return status === "error" ? (
      <Page type="overview" description={PAGE_DESCRIPTION}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title="Could not load connector coverage"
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
      description={PAGE_DESCRIPTION}
      notice={status === "error" ? (
        <PageFailure
          kind="refresh"
          title="Could not refresh connector coverage"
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
      <ConnectorList
        connectors={coverage.connectors}
        opened={selected?.provider}
        onOpen={(provider) => onNavigateSearch(connectorPeekSearch(provider), { replace: selected !== undefined, settled: true })}
      />
    </Page>
  );
}
