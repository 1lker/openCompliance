import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { ApiError } from "../shared/apiError";
import { Page, PageFailure, Region } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { WorkspacePending } from "../WorkspaceFeedback";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import ConnectorList from "./ConnectorList";
import ConnectorPeek from "./ConnectorPeek";
import { connectorPeekSearch, openedConnectorFromSearch } from "./display";
import FrameworkCounts from "./FrameworkCounts";
import { useConnectorCoverage } from "./useConnectorCoverage";

const LIST_SEARCH = "?view=connector-coverage";
const ADMIN_PAGE_DESCRIPTION = "How your active framework requirements map to automated connector tests.";
const PROGRAM_PAGE_DESCRIPTION = "What each connector tests and which of your framework requirements that supports.";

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
  // Administrators already have the unified 37-tool directory on All connectors; roles without
  // workspace administration (e.g. Compliance Manager) inspect connectors once here.
  const canOpenConnectors = !lacksViewCapability(access, "connectors");
  const pageDescription = canOpenConnectors ? ADMIN_PAGE_DESCRIPTION : PROGRAM_PAGE_DESCRIPTION;

  if (status === "unavailable") {
    return (
      <Page type="overview" description={pageDescription}>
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
      <Page type="overview" description={pageDescription}>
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
      description={pageDescription}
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
      {canOpenConnectors ? (
        <Region
          title="Connectors"
          meta={coverage.connectors.length === 1 ? "1 connector" : `${coverage.connectors.length} connectors`}
        >
          <Text color="secondary">
            Inspect each connector&apos;s tests and mapped requirements in{" "}
            <Link href={workspaceHref("connectors")} type="inherit" hasUnderline>All connectors</Link>.
          </Text>
        </Region>
      ) : (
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
