import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { WorkspacePending } from "../WorkspaceFeedback";
import { CheckTimestamp } from "../WorkspaceOverview";
import GoogleDirectoryRunSection from "./GoogleDirectoryRunSection";
import GoogleWorkspaceSetupGuidance from "./GoogleWorkspaceSetupGuidance";
import { useGoogleWorkspaceConnector } from "./useGoogleWorkspaceConnector";
import "./google-workspace.css";

export default function GoogleWorkspaceConnector({
  access,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const consentHeadingId = useId();
  const { viewState, consentState, exportState, refresh, startConsent, exportRun } =
    useGoogleWorkspaceConnector(access, onAccessChange);

  if (viewState.kind === "loading") {
    return <WorkspacePending view="google-workspace" />;
  }

  if (viewState.kind === "demo_disabled") {
    return (
      <VStack gap={5} className="gws-connector-root">
        <Banner
          status="info"
          title={<Heading level={2}>Google Workspace Directory is disabled in the demo workspace</Heading>}
          description="On-demand Google Directory consent and stored Directory runs are available only in non-demo private workspaces configured with shared OIDC sign-in and MFA."
        />
        <GoogleWorkspaceSetupGuidance workspaceId={access.workspaceId} />
      </VStack>
    );
  }

  if (viewState.kind === "scope_unavailable") {
    return (
      <VStack gap={5} className="gws-connector-root">
        <EmptyState
          title="Google Workspace operator access unavailable"
          description="Google Workspace Directory runs are unavailable in this workspace scope."
          headingLevel={2}
          actions={
            <Button
              label="Recheck access"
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
          title={<Heading level={2}>Could not load Google Workspace Directory</Heading>}
          description="The latest Google Workspace Directory state could not be retrieved. Try again."
          endContent={<Button label="Retry" onClick={refresh} />}
        />
      </VStack>
    );
  }

  const canStartConsent = viewState.oidc && consentState.kind !== "unconfigured";

  return (
    <VStack gap={5} className="gws-connector-root">
      {viewState.refreshFailed && (
        <Banner
          status="warning"
          role="status"
          title="Google Workspace data could not be refreshed"
          description={
            <>
              Showing results loaded at <CheckTimestamp value={viewState.loadedAt} />.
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
        <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
          <VStack gap={1}>
            <Heading level={2} id={consentHeadingId}>
              On-demand Directory collection
            </Heading>
            <Text as="p" color="secondary">
              Collects read-only 2-Step Verification flags for the selected Google Workspace
              super-admin roster in workspace{" "}
              <Code size="inherit">
                <bdi>{access.workspaceId}</bdi>
              </Code>
              . Each consent attempt expires after 10 minutes and stores no standing OAuth token.
            </Text>
          </VStack>
          {canStartConsent && (
            <Button
              label="Start Directory consent"
              isLoading={consentState.kind === "starting"}
              isDisabled={consentState.kind === "starting"}
              onClick={() => void startConsent()}
            />
          )}
        </HStack>

        {!viewState.oidc && (
          <Banner
            status="info"
            title="Shared OIDC sign-in required for new Directory consent"
            description="Starting a new Google Workspace Directory collection requires shared OIDC sign-in with MFA and the server-side connector configuration below. Previously recorded runs in this workspace remain readable and exportable."
          />
        )}

        {viewState.oidc && consentState.kind === "unconfigured" && (
          <Banner
            status="warning"
            role="alert"
            title="Google Workspace connector is not configured for this workspace"
            description={
              <>
                New Directory consent is unavailable because the server does not have an active
                Google Workspace configuration for{" "}
                <Code size="inherit">
                  <bdi>{access.workspaceId}</bdi>
                </Code>
                . Configure the deployment settings below and recreate the app service. Previously
                recorded runs remain readable and exportable.
              </>
            }
          />
        )}

        {consentState.kind === "error" && (
          <Banner
            status="error"
            role="alert"
            title="Could not start Google Workspace consent"
            description="The server could not issue a one-time Google OAuth consent URL. Try again."
          />
        )}
      </VStack>

      <GoogleDirectoryRunSection
        latest={viewState.latest}
        exportState={exportState}
        onExport={(run) => void exportRun(run)}
      />

      <GoogleWorkspaceSetupGuidance workspaceId={access.workspaceId} />
    </VStack>
  );
}
