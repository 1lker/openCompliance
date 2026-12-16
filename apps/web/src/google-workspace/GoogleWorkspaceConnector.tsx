import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { collectionBlock, CollectionNotice } from "../connectors/CollectionNotice";
import { connectionHeaderLinks } from "../connectors/connectionMenu";
import { ConnectionStateText } from "../connectors/ConnectionStateText";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import type { Connector } from "../connectors/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import type { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, Page, PageFailure, PageHeaderMenu, TightStack } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { WorkspacePending } from "../WorkspaceFeedback";
import GoogleConnectionSection from "./GoogleConnectionSection";
import GoogleDirectoryRunSection from "./GoogleDirectoryRunSection";
import GoogleRosterSection from "./GoogleRosterSection";
import GoogleScopeList from "./GoogleScopeList";
import { ConsentDrawer, RosterDecisionDrawer, type RosterDecisionTarget } from "./GoogleWorkspaceDrawers";
import { GOOGLE_SCOPES } from "./transport";
import type { GoogleWorkspaceStatus } from "./types";
import { useGoogleWorkspaceConnector } from "./useGoogleWorkspaceConnector";
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { PageUnavailable } from "../routes/ViewUnavailable";

const GWS_MARK = { kind: "connector", id: "google_workspace" } as const;
const scheduleSubtitleText = () => connectorText("providers.googleWorkspace.scheduledRunsCollectWithTheStoredRefreshToken");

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
    return connectorText("providers.googleWorkspace.openDifferences", { count: roster.differences.length, amount: formatCount(roster.differences.length) });
  }
  if (checked === 0) return connectorText("providers.googleWorkspace.noneConfirmed");
  return connectorText("providers.common.accountsCount", { count: checked, amount: formatCount(checked) });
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
  const { t: tProvider } = useTranslation("evidence-connectors");
  if (refreshFailed) {
    return (
      <PageFailure
        kind="refresh"
        title={tProvider("providers.googleWorkspace.googleWorkspaceDataCouldNotBeRefreshed")}
        loadedAt={loadedAt}
        onRetry={onRefresh}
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
        title={tProvider("providers.googleWorkspace.googleNoLongerAcceptsTheStoredAccess")}
        description={tProvider("providers.googleWorkspace.theScheduleStaysOnAndEachScheduledRun")}
      />
    );
  }
  if (status && status.grant && status.missingScopes.length > 0) {
    return (
      <Banner
        status="warning"
        title={tProvider("providers.googleWorkspace.googleDidNotGrantEveryRequestedScope")}
        description={(
          <TightStack>
            <Text as="p">
              {tProvider("providers.googleWorkspace.coverageStaysPartialAndAffectedTestsCannotPass")}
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
  const { t: tProvider } = useTranslation("evidence-connectors");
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
        headingId={headingId}
        actions={null}
      >
        <ConnectorNotSetUp
          provider="google_workspace"
          labelledBy={headingId}
          consequence={tProvider("providers.googleWorkspace.googleWorkspaceCollectionsAndScheduledCollectionAreNot")}
          access={access}
        />
      </Page>
    );
  }

  if (viewState.kind === "scope_unavailable") {
    return (
      <Page type="connection" mark={GWS_MARK} actions={null}>
        <PageUnavailable />
      </Page>
    );
  }

  if (viewState.kind === "error") {
    return (
      <Page type="connection" mark={GWS_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={tProvider("providers.googleWorkspace.couldNotLoadGoogleWorkspace")}
          description={tProvider("providers.googleWorkspace.theLatestCollectionCouldNotBeRetrievedTry")}
          onRetry={refresh}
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
        ? tProvider("providers.googleWorkspace.googleWorkspaceTestsCannotRunUntilThisServer")
        : tProvider("providers.googleWorkspace.googleWorkspaceTestsCannotRunUntilThisServer2")
      : tProvider("providers.googleWorkspace.googleWorkspaceTestsCannotRunUntilTheServer");
    return (
      <Page
        type="connection"
        mark={GWS_MARK}
        headingId={headingId}
        actions={null}
        notice={viewState.refreshFailed ? (
          <PageFailure
            kind="refresh"
            title={tProvider("providers.googleWorkspace.googleWorkspaceDataCouldNotBeRefreshed")}
            loadedAt={viewState.loadedAt}
            onRetry={refresh}
          />
        ) : undefined}
      >
        <ConnectorNotSetUp
          provider="google_workspace"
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
        label={tProvider("providers.common.reconnect")}
        variant="primary"
        isDisabled={blocked || busy}
        onClick={openConsent}
      />
    ) : connected ? (
      <Button
        label={hasLatest ? tProvider("providers.common.runAgain") : tProvider("providers.common.runNow")}
        variant="secondary"
        isDisabled={blocked || busy}
        onClick={openConsent}
      />
    ) : (
      <Button
        label={tProvider("providers.googleWorkspace.connectGoogleWorkspace")}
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
          label={tProvider("providers.common.enableSchedule")}
          variant="secondary"
          isDisabled={busy}
          onClick={openSchedule}
        />
      )}
      {runAction}
      <PageHeaderMenu
        label={tProvider("providers.googleWorkspace.moreGoogleWorkspaceActions")}
        items={[
          ...(canEditSchedule ? [{ label: tProvider("providers.common.editSchedule"), isDisabled: busy, onClick: openSchedule }] : []),
          ...(canDisableSchedule ? [{ label: tProvider("providers.common.disableSchedule"), isDisabled: busy, onClick: () => disableSchedule(intervalHours) }] : []),
          ...((canEditSchedule || canDisableSchedule) ? [{ type: "divider" as const }] : []),
          ...connectionHeaderLinks,
          ...(canDisconnect ? [
            { type: "divider" as const },
            { label: tProvider("providers.common.disconnect"), variant: "destructive" as const, isDisabled: busy, onClick: openDisconnect },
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
    <ContentStack as="section" aria-label={tProvider("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={tProvider("providers.googleWorkspace.customer")}>
          {customerId ? <Identifier value={customerId} label={tProvider("providers.googleWorkspace.googleCustomerID")} /> : tProvider("providers.googleWorkspace.notReadYet")}
        </MetadataListItem>
        <MetadataListItem label={tProvider("providers.common.schedule")}>
          {!status || !unattended ? tProvider("providers.googleWorkspace.notSetUp") : scheduleEnabled ? intervalText(intervalHours) : tProvider("providers.common.off")}
        </MetadataListItem>
        <MetadataListItem label={tProvider("providers.common.latestRun")}>
          {viewState.latest
            ? <DateText value={viewState.latest.recordedAt} withTime />
            : viewState.connector?.lastCompleteRunAt
              ? <DateText value={viewState.connector.lastCompleteRunAt} withTime />
              : tProvider("providers.common.noRunYet")}
        </MetadataListItem>
        <MetadataListItem label={tProvider("providers.common.nextRun")}>
          {blocked
            ? tProvider("providers.common.stopped")
            : scheduleEnabled && schedule?.nextRunAt
              ? <DateText value={schedule.nextRunAt} withTime />
              : tProvider("providers.common.notScheduled")}
        </MetadataListItem>
        {status && (
          <MetadataListItem label={tProvider("providers.googleWorkspace.roster")}>{rosterSummary(status.roster)}</MetadataListItem>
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
        error={consentState.kind === "error" ? tProvider("providers.googleWorkspace.googleCouldNotBeReachedToStartThe") : ""}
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

      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog
          enabled={scheduleEnabled}
          intervalHours={intervalHours}
          busy={action === "schedule"}
          error={scheduleError}
          subtitle={scheduleSubtitleText()}
          onSave={(hours) => void submitSchedule(hours)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={tProvider("providers.googleWorkspace.disconnectGoogleWorkspace")}
          description={tProvider("providers.googleWorkspace.openComplianceRevokesTheStoredTokenAtGoogle")}
          actionLabel={tProvider("providers.common.disconnect")}
          isBusy={action === "disconnect"}
          error={disconnectError || undefined}
          onConfirm={() => void confirmDisconnect()}
        />
      </OverlayPresence>
    </>
  );

  return (
    <Page
      type="connection"
      mark={GWS_MARK}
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
        <ContentStack as="section" aria-label={!viewState.oidc ? tProvider("providers.googleWorkspace.sharedSignIn") : tProvider("providers.googleWorkspace.newCollections")}>
          <NotSetUp
            capability={!viewState.oidc ? tProvider("providers.googleWorkspace.sharedSignIn") : tProvider("providers.googleWorkspace.newCollections")}
            headingLevel={2}
            consequence={!viewState.oidc
              ? tProvider("providers.googleWorkspace.newGoogleWorkspaceCollectionsCannotStartUntilThis")
              : tProvider("providers.googleWorkspace.newGoogleWorkspaceCollectionsCannotStartUntilThe")}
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

      {status && (
        <GoogleConnectionSection
          status={status}
          access={access}
          showScheduledNotSetUp={canStartConsent && status.unattended === "not_set_up"}
        />
      )}
    </Page>
  );
}
