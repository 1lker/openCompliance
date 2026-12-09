import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { Page } from "../ui/layout";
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
        <EmptyState title="Connector coverage unavailable" headingLevel={2}
          description="Recheck access to reload, or ask a workspace administrator to confirm your access."
          actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />
      </Page>
    );
  }
  if (!coverage) {
    return status === "error" ? (
      <Page type="overview" description={PAGE_DESCRIPTION}>
        <Banner status="error" role="alert" title="Could not load connector coverage."
          endContent={<Button label="Retry" variant="secondary" onClick={reload} />} />
      </Page>
    ) : <WorkspacePending view="connector-coverage" />;
  }

  const opened = openedConnectorFromSearch(search);
  const selectedIndex = opened ? coverage.connectors.findIndex((connector) => connector.provider === opened) : -1;
  const selected = selectedIndex >= 0 ? coverage.connectors[selectedIndex] : undefined;
  const previous = selectedIndex > 0 ? coverage.connectors[selectedIndex - 1] : undefined;
  const next = selectedIndex >= 0 && selectedIndex < coverage.connectors.length - 1
    ? coverage.connectors[selectedIndex + 1]
    : undefined;
  return (
    <Page
      type="overview"
      description={PAGE_DESCRIPTION}
      notice={status === "error" ? (
        <Banner status="warning" role="alert" title="Could not refresh connector coverage."
          description={loadedAt ? <>Showing results loaded <DateText value={loadedAt} withTime />.</> : undefined}
          endContent={<Button label="Retry" variant="secondary" onClick={reload} />} />
      ) : undefined}
      overlays={selected ? (
        <ConnectorPeek
          access={access}
          connector={selected}
          hasFrameworks={coverage.frameworks.length > 0}
          onClose={() => onNavigateSearch(LIST_SEARCH, { unwindPeek: true, settled: true })}
          onPrevious={previous ? () => onNavigateSearch(connectorPeekSearch(previous.provider), { replace: true, settled: true }) : undefined}
          onNext={next ? () => onNavigateSearch(connectorPeekSearch(next.provider), { replace: true, settled: true }) : undefined}
          hasNavigation={coverage.connectors.length > 1}
        />
      ) : undefined}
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
