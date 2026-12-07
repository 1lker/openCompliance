import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { collectionBlock, CollectionNotice } from "../connectors/CollectionNotice";
import { ConnectionFacts } from "../connectors/ConnectionFacts";
import { ConnectionStateText } from "../connectors/ConnectionStateText";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import type { Connector } from "../connectors/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { PageHeaderMenu, PageHeaderStatus } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import GoogleConnectionSection from "./GoogleConnectionSection";
import GoogleDirectoryRunSection from "./GoogleDirectoryRunSection";
import GoogleRosterSection from "./GoogleRosterSection";
import GoogleScopeList from "./GoogleScopeList";
import { ConsentDrawer, RosterDecisionDrawer, type RosterDecisionTarget } from "./GoogleWorkspaceDrawers";
import GoogleWorkspaceSetupGuidance from "./GoogleWorkspaceSetupGuidance";
import { GOOGLE_SCOPES } from "./transport";
import type { GoogleConsentState, GoogleWorkspaceStatus } from "./types";
import { useGoogleWorkspaceConnector } from "./useGoogleWorkspaceConnector";
import "./google-workspace.css";

const SCHEDULE_SUBTITLE = "Scheduled runs collect with the stored refresh token, without a browser.";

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

function rosterSummary(roster: GoogleWorkspaceStatus["roster"]): string {
  const checked = roster.entries.filter((entry) => entry.state === "expected").length;
  if (roster.differences.length > 0) {
    return `${roster.differences.length} difference${roster.differences.length === 1 ? "" : "s"} open`;
  }
  if (checked === 0) return "None confirmed";
  return checked === 1 ? "1 account" : `${checked} accounts`;
}

/** The one notice the page shows (DESIGN.md pattern 18), most pressing first. */
function PageNotice({
  refreshFailed,
  loadedAt,
  connector,
  revoked,
  oidc,
  status,
  consentState,
  onRefresh,
}: {
  refreshFailed: boolean;
  loadedAt: string;
  connector: Connector | undefined;
  revoked: boolean;
  oidc: boolean;
  status: GoogleWorkspaceStatus | null;
  consentState: GoogleConsentState;
  onRefresh: () => void;
}) {
  if (refreshFailed) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Google Workspace data could not be refreshed"
        description={<>Showing results loaded at <DateText value={loadedAt} withTime />.</>}
        endContent={<Button label="Retry" onClick={onRefresh} />}
      />
    );
  }
  if (connector && collectionBlock(connector)) {
    return <CollectionNotice connector={connector} />;
  }
  if (revoked) {
    return (
      <Banner
        status="error"
        role="alert"
        title="Google no longer accepts the stored access"
        description="The schedule stays on, and each scheduled run records insufficient evidence until an operator reconnects or disables the schedule. Earlier collections and checks stay. Any operator in this workspace can reconnect."
      />
    );
  }
  if (!oidc) {
    return (
      <Banner
        status="info"
        isDismissable
        title="Shared sign-in is required to start a collection"
        description="Starting a collection needs shared single sign-in with multi-factor authentication and the server settings below. Earlier collections stay readable and can still be exported."
      />
    );
  }
  if (status === null || consentState.kind === "unconfigured") {
    return (
      <Banner
        status="warning"
        role="alert"
        title="Google Workspace is not set up for this workspace"
        description="The server has no active Google Workspace settings for this workspace, so a new collection cannot start. Add the settings below and restart the app. Earlier collections stay readable and can still be exported."
      />
    );
  }
  if (status.grant && status.missingScopes.length > 0) {
    return (
      <Banner
        status="warning"
        title="Google did not grant every requested scope"
        description={(
          <VStack gap={1}>
            <Text as="p">
              Coverage stays partial and the check cannot pass until an operator reconnects and grants:
            </Text>
            <GoogleScopeList scopes={status.missingScopes} />
          </VStack>
        )}
      />
    );
  }
  if (status.unattended === "not_set_up") {
    return (
      <Banner
        status="warning"
        title="Scheduled collection is not set up on this server"
        description="A server administrator sets OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE and restarts Open Compliance. Until then an operator approves access in Google for each collection, and nothing is stored."
      />
    );
  }
  return null;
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
  const toast = useActionToast();
  const [consenting, setConsenting] = useState(false);
  const [reviewing, setReviewing] = useState<RosterDecisionTarget | null>(null);
  const [decisionError, setDecisionError] = useState("");
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const ready = viewState.kind === "ready";
  const status = ready ? viewState.status : null;
  const canStartConsent = ready && viewState.oidc && status !== null && consentState.kind !== "unconfigured";
  const startingConsent = consentState.kind === "starting";
  const blocked = ready && collectionBlock(viewState.connector) !== undefined;
  const canConnect = canStartConsent && !blocked;
  const unattended = status?.unattended === "available";
  const revoked = status !== null && status.health === "revoked" && status.grant === null;
  const schedule = status?.schedule ?? null;
  const scheduleEnabled = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const hasLatest = ready && viewState.latest !== null;
  const hasGrant = Boolean(status?.grant);
  const connected = hasGrant || hasLatest;
  const busy = action !== null;

  const canEnableSchedule = canConnect && unattended && hasGrant && !scheduleEnabled;
  const canEditSchedule = canConnect && unattended && hasGrant && scheduleEnabled;
  const canDisableSchedule = canConnect && unattended && scheduleEnabled;
  const canDisconnect = canConnect && hasGrant;

  const openSchedule = useCallback(() => {
    toast.clearFailures();
    setScheduleError("");
    setEditingSchedule(true);
  }, [toast]);

  const openDisconnect = useCallback(() => {
    toast.clearFailures();
    setDisconnectError("");
    setConfirmingDisconnect(true);
  }, [toast]);

  const openConsent = useCallback(() => {
    setConsenting(true);
  }, []);

  useEffect(() => {
    if (!ready) {
      onHeaderAction(null);
      return;
    }
    const runAction = canStartConsent ? (
      revoked ? (
        <Button
          label="Reconnect"
          variant="primary"
          isDisabled={blocked || busy}
          onClick={openConsent}
        />
      ) : connected ? (
        <Button
          label={hasLatest ? "Run again" : "Run now"}
          variant="secondary"
          isDisabled={blocked || busy}
          onClick={openConsent}
        />
      ) : (
        <Button
          label="Connect Google Workspace"
          variant="primary"
          isDisabled={blocked || busy}
          onClick={openConsent}
        />
      )
    ) : null;

    onHeaderAction(
      <>
        {canEnableSchedule && (
          <Button
            label="Enable schedule"
            variant="secondary"
            isDisabled={busy}
            onClick={openSchedule}
          />
        )}
        {runAction}
        <PageHeaderMenu
          label="More Google Workspace actions"
          items={[
            ...(canEditSchedule ? [{ label: "Edit schedule", isDisabled: busy, onClick: openSchedule }] : []),
            ...(canDisableSchedule ? [{ label: "Disable schedule", isDisabled: busy, onClick: () => disableSchedule(intervalHours) }] : []),
            ...((canEditSchedule || canDisableSchedule) ? [{ type: "divider" as const }] : []),
            { label: "Open Setup check", href: views["setup-check"].href },
            { label: "Manage connectors", href: views.connectors.href },
            ...(canDisconnect ? [
              { type: "divider" as const },
              { label: "Disconnect", variant: "destructive" as const, isDisabled: busy, onClick: openDisconnect },
            ] : []),
          ]}
        />
      </>,
    );
  }, [
    ready,
    canStartConsent,
    connected,
    hasLatest,
    revoked,
    blocked,
    busy,
    canEnableSchedule,
    canEditSchedule,
    canDisableSchedule,
    canDisconnect,
    intervalHours,
    openConsent,
    openSchedule,
    openDisconnect,
    disableSchedule,
    onHeaderAction,
  ]);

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

  async function submitSchedule(hours: number) {
    setScheduleError("");
    const failure = await saveSchedule(hours);
    if (failure) setScheduleError(failure);
    else setEditingSchedule(false);
  }

  async function confirmDisconnect() {
    setDisconnectError("");
    const failure = await disconnect();
    if (failure) setDisconnectError(failure);
    else setConfirmingDisconnect(false);
  }

  const customerId = viewState.latest?.receipt.customerId ?? viewState.connector?.resources[0] ?? null;
  const needsServerSetup = !viewState.oidc || status === null || consentState.kind === "unconfigured"
    || status.unattended === "not_set_up";

  return (
    <VStack gap={6} className="gws-connector-root">
      <PageHeaderStatus>
        {viewState.connector
          ? <ConnectionStateText connector={viewState.connector} />
          : <ConnectorHealthText state={status === null ? "not_configured" : viewState.health} />}
      </PageHeaderStatus>

      <PageNotice
        refreshFailed={viewState.refreshFailed}
        loadedAt={viewState.loadedAt}
        connector={viewState.connector}
        revoked={revoked}
        oidc={viewState.oidc}
        status={status}
        consentState={consentState}
        onRefresh={refresh}
      />

      <section aria-label="Connection">
        <Panel>
          <ConnectionFacts>
            <MetadataListItem label="Customer">
              {customerId ? <Identifier value={customerId} label="Google customer ID" /> : "Not read yet"}
            </MetadataListItem>
            <MetadataListItem label="Schedule">
              {!status || !unattended ? "Not set up" : scheduleEnabled ? intervalText(intervalHours) : "Off"}
            </MetadataListItem>
            <MetadataListItem label="Latest run">
              {viewState.latest
                ? <DateText value={viewState.latest.recordedAt} withTime />
                : viewState.connector?.lastCompleteRunAt
                  ? <DateText value={viewState.connector.lastCompleteRunAt} withTime />
                  : "No run yet"}
            </MetadataListItem>
            <MetadataListItem label="Next run">
              {blocked
                ? "Stopped"
                : scheduleEnabled && schedule?.nextRunAt
                  ? <DateText value={schedule.nextRunAt} withTime />
                  : "Not scheduled"}
            </MetadataListItem>
            {status && (
              <MetadataListItem label="Roster">{rosterSummary(status.roster)}</MetadataListItem>
            )}
          </ConnectionFacts>
        </Panel>
      </section>

      <GoogleDirectoryRunSection
        latest={viewState.latest}
        exportState={exportState}
        onExport={(run) => void exportRun(run)}
      />

      {status && (
        <GoogleRosterSection
          roster={status.roster}
          busy={busy || !canConnect}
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

      {status && <GoogleConnectionSection status={status} />}

      {needsServerSetup && <GoogleWorkspaceSetupGuidance />}

      <ConsentDrawer
        isOpen={consenting && consentState.kind !== "unconfigured"}
        unattended={unattended}
        reconnecting={hasGrant || revoked}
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

      {editingSchedule && (
        <ScheduleDialog
          enabled={scheduleEnabled}
          intervalHours={intervalHours}
          busy={action === "schedule"}
          error={scheduleError}
          subtitle={SCHEDULE_SUBTITLE}
          onSave={(hours) => void submitSchedule(hours)}
          onClose={() => setEditingSchedule(false)}
        />
      )}

      {confirmingDisconnect && (
        <AlertDialog
          isOpen
          onOpenChange={(open) => {
            if (!open && action !== "disconnect") setConfirmingDisconnect(false);
          }}
          title="Disconnect Google Workspace?"
          description={[
            disconnectError,
            "Open Compliance revokes the stored token at Google, deletes it, stops the schedule and marks the connector disconnected. Earlier collections and checks stay. To collect again, reconnect on the Connectors screen.",
          ]
            .filter(Boolean)
            .join(" ")}
          actionLabel="Disconnect"
          isActionLoading={action === "disconnect"}
          onAction={() => void confirmDisconnect()}
        />
      )}
    </VStack>
  );
}
