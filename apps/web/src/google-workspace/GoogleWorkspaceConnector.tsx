import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useId, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { collectionBlock, CollectionNotice } from "../connectors/CollectionNotice";
import { DateText } from "../ui/DateText";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { WorkspacePending } from "../WorkspaceFeedback";
import GoogleDirectoryRunSection from "./GoogleDirectoryRunSection";
import GoogleWorkspaceSetupGuidance from "./GoogleWorkspaceSetupGuidance";
import { useGoogleWorkspaceConnector } from "./useGoogleWorkspaceConnector";
import "./google-workspace.css";
import { views } from "../workspace-nav";

export default function GoogleWorkspaceConnector({
  access,
  onAccessChange,
  onHeaderAction,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  onHeaderAction: (action: ReactNode) => void;
}) {
  const consentHeadingId = useId();
  const { viewState, consentState, exportState, refresh, startConsent, exportRun } =
    useGoogleWorkspaceConnector(access, onAccessChange);

  const canStartConsent =
    viewState.kind === "ready" && viewState.oidc && consentState.kind !== "unconfigured";
  const startingConsent = consentState.kind === "starting";
  const blocked = viewState.kind === "ready" && collectionBlock(viewState.connector) !== undefined;

  useEffect(() => {
    onHeaderAction(
      canStartConsent ? (
        <Button
          label="Start collection"
          variant="primary"
          isLoading={startingConsent}
          isDisabled={startingConsent || blocked}
          onClick={() => void startConsent()}
        />
      ) : null,
    );
  }, [canStartConsent, startingConsent, blocked, startConsent, onHeaderAction]);

  useEffect(() => () => onHeaderAction(null), [onHeaderAction]);

  if (viewState.kind === "loading") {
    return <WorkspacePending view="google-workspace" />;
  }

  if (viewState.kind === "demo_disabled") {
    return (
      <VStack gap={5} className="gws-connector-root">
        <Banner
          status="info"
          isDismissable
          title={<Heading level={2}>Google Workspace is not available in the demo workspace</Heading>}
          description="Collections run only in private workspaces that use shared sign-in with multi-factor authentication. The setup below applies to your own installation."
        />
        <GoogleWorkspaceSetupGuidance />
      </VStack>
    );
  }

  if (viewState.kind === "scope_unavailable") {
    return (
      <VStack gap={5} className="gws-connector-root">
        <EmptyState
          title="Google Workspace is unavailable"
          description="This workspace cannot run Google Workspace collections."
          headingLevel={2}
          actions={
            <Button
              label="Check again"
              variant="secondary"
              onClick={() => onAccessChange()}
            />
          }
        />
      </VStack>
    );
  }

  if (viewState.kind === "error") {
    return (
      <VStack gap={5} className="gws-connector-root">
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load Google Workspace</Heading>}
          description="The latest collection could not be retrieved. Try again."
          endContent={<Button label="Retry" onClick={refresh} />}
        />
      </VStack>
    );
  }

  return (
    <VStack gap={5} className="gws-connector-root">
      <Text as="p" color="secondary">
        Checks that every selected Google Workspace super-admin has 2-Step Verification enforced.
      </Text>
      <HStack><Button label="Manage connectors" variant="secondary" href={views.connectors.href} /></HStack>
      {viewState.connector && <CollectionNotice connector={viewState.connector} />}

      {collectionBlock(viewState.connector) !== "disconnected" && (
        <MetadataList label={{ position: "top" }}>
          <MetadataListItem label="Connection">
            <ConnectorHealthText state={viewState.health} />
          </MetadataListItem>
        </MetadataList>
      )}

      {viewState.refreshFailed && (
        <Banner
          status="warning"
          role="status"
          title="Google Workspace data could not be refreshed"
          description={
            <>
              Showing results loaded at <DateText value={viewState.loadedAt} withTime />.
            </>
          }
          endContent={<Button label="Retry" onClick={refresh} />}
        />
      )}

      <VStack
        as="section"
        aria-labelledby={consentHeadingId}
        gap={3}
        className="gws-surface gws-surface-padded"
      >
        <VStack gap={1}>
          <Heading level={2} id={consentHeadingId}>
            Collect on demand
          </Heading>
          <Text as="p" color="secondary">
            An operator approves read-only access in Google for each collection. The approval
            expires after 10 minutes and Open Compliance keeps no Google access token.
          </Text>
        </VStack>

        {!viewState.oidc && (
          <Banner
            status="info"
            isDismissable
            title="Shared sign-in is required to start a collection"
            description="Starting a collection needs shared single sign-in with multi-factor authentication and the server settings below. Earlier collections stay readable and can still be exported."
          />
        )}

        {viewState.oidc && consentState.kind === "unconfigured" && (
          <Banner
            status="warning"
            role="alert"
            title="Google Workspace is not set up for this workspace"
            description="The server has no active Google Workspace settings for this workspace, so a new collection cannot start. Add the settings below and restart the app. Earlier collections stay readable and can still be exported."
          />
        )}

        {consentState.kind === "error" && (
          <Banner
            status="error"
            role="alert"
            title="Could not start the collection"
            description="Google could not be reached to start the approval. Try again."
          />
        )}
      </VStack>

      <GoogleDirectoryRunSection
        latest={viewState.latest}
        exportState={exportState}
        onExport={(run) => void exportRun(run)}
      />

      <GoogleWorkspaceSetupGuidance />
    </VStack>
  );
}
