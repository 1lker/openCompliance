import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { useIsNarrow } from "../framework-packs/useFrameworkPacks";
import { PageHeaderDescription } from "../ui/PageHeader";
import { WorkspacePending } from "../WorkspaceFeedback";
import ConnectorList from "./ConnectorList";
import ConnectorPeek from "./ConnectorPeek";
import FrameworkCounts from "./FrameworkCounts";
import { useConnectorCoverage } from "./useConnectorCoverage";

const LIST_SEARCH = "?view=connector-coverage";
const CONNECTOR_PARAM = "connector";

/** The connector in the URL, when the link names exactly one. */
function openedConnector(search: string) {
  const values = new URLSearchParams(search).getAll(CONNECTOR_PARAM);
  return values.length === 1 ? values[0] : undefined;
}

export default function ConnectorCoverage({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const accessFailure = useCallback((failure: unknown) => {
    onAccessChange(failure instanceof ApiError ? failure : undefined);
  }, [onAccessChange]);
  const { coverage, status, reload } = useConnectorCoverage(access, accessFailure);
  const isNarrow = useIsNarrow();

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

  const opened = openedConnector(search);
  const selected = coverage.connectors.find((connector) => connector.provider === opened);
  return (
    <VStack gap={6}>
      <PageHeaderDescription>What each connector would test and which of your framework requirements that covers.</PageHeaderDescription>
      {status === "error" && (
        <Banner status="error" role="alert" title="Could not refresh connector coverage."
          endContent={<Button label="Retry" variant="secondary" onClick={reload} />} />
      )}
      <FrameworkCounts frameworks={coverage.frameworks} isNarrow={isNarrow} />
      <ConnectorList connectors={coverage.connectors} opened={selected?.provider} isNarrow={isNarrow} />
      {selected && (
        <ConnectorPeek key={selected.provider} access={access} connector={selected} hasFrameworks={coverage.frameworks.length > 0}
          onClose={() => onNavigateSearch(LIST_SEARCH, { replace: true })} />
      )}
    </VStack>
  );
}
