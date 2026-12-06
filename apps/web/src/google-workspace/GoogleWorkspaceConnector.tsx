import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { collectionBlock, CollectionNotice } from "../connectors/CollectionNotice";
import { ConnectionFacts } from "../connectors/ConnectionFacts";
import { ConnectionStateText } from "../connectors/ConnectionStateText";
import { DateText } from "../ui/DateText";
import { PageHeaderDescription } from "../ui/PageHeader";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { WorkspacePending } from "../WorkspaceFeedback";
import GoogleConnectionSection from "./GoogleConnectionSection";
import GoogleDirectoryRunSection from "./GoogleDirectoryRunSection";
import GoogleRosterSection from "./GoogleRosterSection";
import { ConsentDrawer, RosterDecisionDrawer, type RosterDecisionTarget } from "./GoogleWorkspaceDrawers";
import GoogleWorkspaceSetupGuidance from "./GoogleWorkspaceSetupGuidance";
import { GOOGLE_SCOPES } from "./transport";
import type { GoogleWorkspaceStatus } from "./types";
import { useGoogleWorkspaceConnector } from "./useGoogleWorkspaceConnector";
import "./google-workspace.css";
import { views } from "../workspace-nav";

/** The drawer's account as the latest status shows it, so a refreshed roster replaces what the drawer opened with. */
function currentTarget(
  target: RosterDecisionTarget | null,
  status: GoogleWorkspaceStatus | null,
): RosterDecisionTarget | null {
  if (!target || !status) return target;
  if (target.kind === "difference") {
    const difference = status.roster.differences.find((item) => item.userId === target.difference.userId);
    return difference ? { kind: "difference", difference } : target;
  }
  const entry = status.roster.entries.find((item) => item.userId === target.entry.userId);
  return entry ? { kind: "excluded", entry } : target;
}

export default function GoogleWorkspaceConnector({
  access,
  onAccessChange,
  onHeaderAction,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  onHeaderAction: (action: ReactNode) => void;
}) {
  const {
    viewState,
    consentState,
    exportState,
    action,
    refresh,
    startConsent,
    exportRun,
    saveSchedule,
    disableSchedule,
    decide,
    disconnect,
  } = useGoogleWorkspaceConnector(access, onAccessChange);
  const [consenting, setConsenting] = useState(false);
  const [reviewing, setReviewing] = useState<RosterDecisionTarget | null>(null);
  const [decisionError, setDecisionError] = useState("");

  const status = viewState.kind === "ready" ? viewState.status : null;
  const canStartConsent =
    viewState.kind === "ready" && viewState.oidc && status !== null && consentState.kind !== "unconfigured";
  const startingConsent = consentState.kind === "starting";
  const blocked = viewState.kind === "ready" && collectionBlock(viewState.connector) !== undefined;
  // A connection that was set up is the one that has its stored access or a health other than "not set up" or "revoked".
  const connected = status !== null
    && (status.grant !== null || (status.health !== "not_configured" && status.health !== "revoked"));

  const ready = viewState.kind === "ready";
  useEffect(() => {
    onHeaderAction(
      ready ? (
        <>
          {canStartConsent && (
            <Button
              label="Start collection"
              variant={connected ? "secondary" : "primary"}
              isDisabled={blocked || action !== null}
              onClick={() => setConsenting(true)}
            />
          )}
          <MoreMenu label="More Google Workspace actions" size="lg" alignment="end"
            items={[{ label: "Manage connectors", href: views.connectors.href }]} />
        </>
      ) : null,
    );
  }, [ready, canStartConsent, connected, blocked, action, onHeaderAction]);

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

  const unattended = status?.unattended === "available";
  const revoked = status !== null && status.health === "revoked" && status.grant === null;
  const canConnect = canStartConsent && !blocked;

  const target = currentTarget(reviewing, status);

  async function saveDecision(decision: "accept" | "exclude", reason: string) {
    if (!target) return;
    setDecisionError("");
    const userId = target.kind === "difference" ? target.difference.userId : target.entry.userId;
    const administrator = target.kind === "difference" ? target.difference.administrator : null;
    const shownRoles = administrator
      ? { superAdmin: administrator.superAdmin, delegated: administrator.delegated, viaGroup: administrator.viaGroup }
      : null;
    const failure = await decide(userId, decision, reason, shownRoles);
    if (failure) setDecisionError(failure);
    else setReviewing(null);
  }

  return (
    <VStack gap={5} className="gws-connector-root">
      <PageHeaderDescription>
        Checks that every administrator in the confirmed roster has 2-Step Verification enrolled and enforced.
      </PageHeaderDescription>
      {viewState.connector && <CollectionNotice connector={viewState.connector} />}

      {collectionBlock(viewState.connector) !== "disconnected" && (
        <ConnectionFacts>
          <MetadataListItem label="Connection">
            {viewState.connector
              ? <ConnectionStateText connector={viewState.connector} />
              : <ConnectorHealthText state={status === null ? "not_configured" : viewState.health} />}
          </MetadataListItem>
          {viewState.connector && (
            <MetadataListItem label="Last complete run">
              {viewState.connector.lastCompleteRunAt
                ? <DateText value={viewState.connector.lastCompleteRunAt} withTime />
                : "None yet"}
            </MetadataListItem>
          )}
        </ConnectionFacts>
      )}

      {status?.unattended === "not_set_up" && (
        <Banner
          status="warning"
          title="Scheduled collection is not set up on this server"
          description="A server administrator sets OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE and restarts Open Compliance. Until then an operator approves access in Google for each collection, and nothing is stored."
        />
      )}

      {revoked && (
        <Banner
          status="error"
          role="alert"
          title="Google no longer accepts the stored access"
          description="The schedule stays on, and each scheduled run records insufficient evidence until an operator reconnects or disables the schedule. Earlier collections and checks stay. Any operator in this workspace can reconnect."
        />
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

      {!viewState.oidc && (
        <Banner
          status="info"
          isDismissable
          title="Shared sign-in is required to start a collection"
          description="Starting a collection needs shared single sign-in with multi-factor authentication and the server settings below. Earlier collections stay readable and can still be exported."
        />
      )}

      {viewState.oidc && (status === null || consentState.kind === "unconfigured") && (
        <Banner
          status="warning"
          role="alert"
          title="Google Workspace is not set up for this workspace"
          description="The server has no active Google Workspace settings for this workspace, so a new collection cannot start. Add the settings below and restart the app. Earlier collections stay readable and can still be exported."
        />
      )}

      {status && (
        <GoogleConnectionSection
          status={status}
          canConnect={canConnect}
          revoked={revoked}
          action={action}
          onConnect={() => setConsenting(true)}
          onSaveSchedule={saveSchedule}
          onDisableSchedule={disableSchedule}
          onDisconnect={disconnect}
        />
      )}

      {status && (
        <GoogleRosterSection
          roster={status.roster}
          busy={action !== null || !canConnect}
          onReview={(difference) => {
            setDecisionError("");
            setReviewing({ kind: "difference", difference });
          }}
          onReturn={(entry) => {
            setDecisionError("");
            setReviewing({ kind: "excluded", entry });
          }}
        />
      )}

      <GoogleDirectoryRunSection
        latest={viewState.latest}
        exportState={exportState}
        onExport={(run) => void exportRun(run)}
      />

      <GoogleWorkspaceSetupGuidance />

      <ConsentDrawer
        isOpen={consenting && consentState.kind !== "unconfigured"}
        unattended={unattended}
        reconnecting={Boolean(status?.grant) || revoked}
        scopes={status?.requestedScopes ?? GOOGLE_SCOPES}
        busy={startingConsent}
        error={consentState.kind === "error" ? "Google could not be reached to start the approval. Try again." : ""}
        onContinue={() => void startConsent()}
        onClose={() => setConsenting(false)}
      />

      <RosterDecisionDrawer
        target={target}
        busy={action === "decide"}
        error={decisionError}
        onSave={(decision, reason) => void saveDecision(decision, reason)}
        onClose={() => setReviewing(null)}
      />
    </VStack>
  );
}
