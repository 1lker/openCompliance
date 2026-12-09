import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { collectionBlock, CollectionNotice } from "../connectors/CollectionNotice";
import { ConnectionStateText } from "../connectors/ConnectionStateText";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import type { Connector } from "../connectors/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import type { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, Page, PageHeaderMenu, TightStack } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import GoogleConnectionSection from "./GoogleConnectionSection";
import GoogleDirectoryRunSection from "./GoogleDirectoryRunSection";
import GoogleRosterSection from "./GoogleRosterSection";
import GoogleScopeList from "./GoogleScopeList";
import { ConsentDrawer, RosterDecisionDrawer, type RosterDecisionTarget } from "./GoogleWorkspaceDrawers";
import { GOOGLE_SCOPES } from "./transport";
import type { GoogleWorkspaceStatus } from "./types";
import { useGoogleWorkspaceConnector } from "./useGoogleWorkspaceConnector";

const GWS_MARK = { kind: "connector", id: "google_workspace" } as const;
const GOOGLE_WORKSPACE_BREADCRUMBS = (
  <Breadcrumbs label="Connector navigation">
    <BreadcrumbItem href={views.connectors.href}>Connectors</BreadcrumbItem>
    <BreadcrumbItem isCurrent>Google Workspace</BreadcrumbItem>
  </Breadcrumbs>
);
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
  status,
  onRefresh,
}: {
  refreshFailed: boolean;
  loadedAt: string;
  connector: Connector | undefined;
  revoked: boolean;
  status: GoogleWorkspaceStatus | null;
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
  if (status && status.grant && status.missingScopes.length > 0) {
    return (
      <Banner
        status="warning"
        title="Google did not grant every requested scope"
        description={(
          <TightStack>
            <Text as="p">
              Coverage stays partial and affected tests cannot pass until an operator reconnects and grants:
            </Text>
            <GoogleScopeList scopes={status.missingScopes} />
          </TightStack>
        )}
      />
    );
  }
  return null;
}

export default function GoogleWorkspaceConnector({
  access,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const headingId = useId();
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

  if (viewState.kind === "loading") {
    return <WorkspacePending view="google-workspace" />;
  }

  if (viewState.kind === "demo_disabled") {
    return (
      <Page
        type="connection"
        mark={GWS_MARK}
        breadcrumbs={GOOGLE_WORKSPACE_BREADCRUMBS}
        headingId={headingId}
        actions={null}
      >
        <NotSetUp
          capability="Google Workspace"
          labelledBy={headingId}
          consequence="Google Workspace collections and scheduled collection are not available in the example workspace. Collections run only in private workspaces that use shared sign-in with multi-factor authentication."
          access={access}
        />
      </Page>
    );
  }

  if (viewState.kind === "scope_unavailable") {
    return (
      <Page type="connection" mark={GWS_MARK} breadcrumbs={GOOGLE_WORKSPACE_BREADCRUMBS} actions={null}>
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
      </Page>
    );
  }

  if (viewState.kind === "error") {
    return (
      <Page type="connection" mark={GWS_MARK} breadcrumbs={GOOGLE_WORKSPACE_BREADCRUMBS} actions={null}>
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load Google Workspace</Heading>}
          description="The latest collection could not be retrieved. Try again."
          endContent={<Button label="Retry" onClick={refresh} />}
        />
      </Page>
    );
  }

  const status = viewState.status;
  const notSetUp = !viewState.oidc || status === null || consentState.kind === "unconfigured";
  const canStartConsent = !notSetUp;
  const hasLatest = viewState.latest !== null;

  if (notSetUp && !hasLatest) {
    const consequence = !viewState.oidc
      ? status === null
        ? "Google Workspace tests cannot run until this server uses shared single sign-in with multi-factor authentication and has Google Workspace settings for this workspace."
        : "Google Workspace tests cannot run until this server uses shared single sign-in with multi-factor authentication."
      : "Google Workspace tests cannot run until the server has Google Workspace settings for this workspace.";
    return (
      <Page
        type="connection"
        mark={GWS_MARK}
        breadcrumbs={GOOGLE_WORKSPACE_BREADCRUMBS}
        headingId={headingId}
        actions={null}
        notice={viewState.refreshFailed ? (
          <Banner
            status="warning"
            role="status"
            title="Google Workspace data could not be refreshed"
            description={<>Showing results loaded at <DateText value={viewState.loadedAt} withTime />.</>}
            endContent={<Button label="Retry" onClick={refresh} />}
          />
        ) : undefined}
      >
        <NotSetUp
          capability="Google Workspace"
          labelledBy={headingId}
          consequence={consequence}
          access={access}
        />
      </Page>
    );
  }

  const startingConsent = consentState.kind === "starting";
  const blocked = collectionBlock(viewState.connector) !== undefined;
  const canConnect = canStartConsent && !blocked;
  const unattended = status?.unattended === "available";
  const revoked = status !== null && status.health === "revoked" && status.grant === null;
  const schedule = status?.schedule ?? null;
  const scheduleEnabled = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const hasGrant = Boolean(status?.grant);
  const connected = hasGrant || hasLatest;
  const busy = action !== null;

  const canEnableSchedule = canConnect && unattended && hasGrant && !scheduleEnabled;
  const canEditSchedule = canConnect && unattended && hasGrant && scheduleEnabled;
  const canDisableSchedule = canConnect && unattended && scheduleEnabled;
  const canDisconnect = canConnect && hasGrant;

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

  const headerActions = (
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
    </>
  );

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

  const facts = (
    <ContentStack as="section" aria-label="Connection">
      <Facts placement="page">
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
      </Facts>
    </ContentStack>
  );

  const overlays = (
    <>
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
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title="Disconnect Google Workspace?"
          description="Open Compliance revokes the stored token at Google, deletes it, stops the schedule and marks the connector disconnected. Earlier collections and checks stay. To collect again, reconnect on the Connectors screen."
          actionLabel="Disconnect"
          isBusy={action === "disconnect"}
          error={disconnectError || undefined}
          onConfirm={() => void confirmDisconnect()}
        />
      )}
    </>
  );

  return (
    <Page
      type="connection"
      mark={GWS_MARK}
      breadcrumbs={GOOGLE_WORKSPACE_BREADCRUMBS}
      status={viewState.connector
        ? <ConnectionStateText connector={viewState.connector} />
        : <ConnectorHealthText state={status === null || consentState.kind === "unconfigured" ? "not_configured" : viewState.health} />}
      actions={headerActions}
      notice={(
        <PageNotice
          refreshFailed={viewState.refreshFailed}
          loadedAt={viewState.loadedAt}
          connector={viewState.connector}
          revoked={revoked}
          status={status}
          onRefresh={refresh}
        />
      )}
      facts={facts}
      overlays={overlays}
    >
      {notSetUp && (
        <ContentStack as="section" aria-label={!viewState.oidc ? "Shared sign-in" : "New collections"}>
          <NotSetUp
            capability={!viewState.oidc ? "Shared sign-in" : "New collections"}
            headingLevel={2}
            consequence={!viewState.oidc
              ? "New Google Workspace collections cannot start until this server uses shared single sign-in with multi-factor authentication. Earlier collections stay readable and can still be exported."
              : "New Google Workspace collections cannot start until the server has Google Workspace settings for this workspace. Earlier collections stay readable and can still be exported."}
            access={access}
          />
        </ContentStack>
      )}

      {canStartConsent && status?.unattended === "not_set_up" && (
        <ContentStack as="section" aria-label="Scheduled collection">
          <NotSetUp
            capability="Scheduled collection"
            headingLevel={2}
            consequence="Scheduled collections without a browser cannot run yet. Until then an operator approves read-only access in Google for each collection, and Open Compliance keeps no token."
            access={access}
          />
        </ContentStack>
      )}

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
    </Page>
  );
}
