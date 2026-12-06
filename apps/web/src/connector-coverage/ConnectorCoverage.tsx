import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { useNarrowViewport } from "../policies/useNarrowViewport";
import { DateText } from "../ui/DateText";
import { PageHeaderDescription } from "../ui/PageHeader";
import { WorkspacePending } from "../WorkspaceFeedback";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import ConnectorList from "./ConnectorList";
import ConnectorPeek from "./ConnectorPeek";
import { connectorPeekSearch, openedConnectorFromSearch } from "./display";
import FrameworkCounts from "./FrameworkCounts";
import { useConnectorCoverage } from "./useConnectorCoverage";

const LIST_SEARCH = "?view=connector-coverage";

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
  const isNarrow = useNarrowViewport();

  if (status === "unavailable") {
    return <EmptyState title="Connector coverage unavailable" headingLevel={2}
      actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />;
  }
  if (!coverage) {
    return status === "error" ? (
      <Banner status="error" role="alert" title="Could not load connector coverage."
        endContent={<Button label="Retry" variant="secondary" onClick={reload} />} />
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
    <VStack gap={6}>
      <PageHeaderDescription>What each connector would test and which of your framework requirements that covers.</PageHeaderDescription>
      {status === "error" && (
        <Banner status="warning" role="alert" title="Could not refresh connector coverage."
          description={loadedAt ? <>Showing results loaded <DateText value={loadedAt} withTime />.</> : undefined}
          endContent={<Button label="Retry" variant="secondary" onClick={reload} />} />
      )}
      <FrameworkCounts frameworks={coverage.frameworks} isNarrow={isNarrow} />
      <ConnectorList
        connectors={coverage.connectors}
        opened={selected?.provider}
        isNarrow={isNarrow}
        onOpen={(provider) => onNavigateSearch(connectorPeekSearch(provider), { replace: selected !== undefined, settled: true })}
      />
      {selected && (
        <ConnectorPeek
          access={access}
          connector={selected}
          hasFrameworks={coverage.frameworks.length > 0}
          isNarrow={isNarrow}
          onClose={() => onNavigateSearch(LIST_SEARCH, { replace: true, settled: true })}
          onPrevious={previous ? () => onNavigateSearch(connectorPeekSearch(previous.provider), { replace: true, settled: true }) : undefined}
          onNext={next ? () => onNavigateSearch(connectorPeekSearch(next.provider), { replace: true, settled: true }) : undefined}
          hasNavigation={coverage.connectors.length > 1}
        />
      )}
    </VStack>
  );
}
