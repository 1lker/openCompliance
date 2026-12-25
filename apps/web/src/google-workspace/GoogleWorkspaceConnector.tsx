import type { ConnectorActions } from "../connector-screen/ConnectorActions";
import ConnectorScreen from "../connector-screen/ConnectorScreen";
import type { ConnectorTestRow } from "../connectors/connectorTestRow";
import { asSentence, connectorCount, connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { collectionBlock, CollectionNotice } from "../connectors/CollectionNotice";
import { useCredentialChange } from "../connectors/connectionMenu";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { ConnectionStateText } from "../connectors/ConnectionStateText";
import { connectionState, lastRunIncomplete } from "../connectors/connectionState";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import type { Connector } from "../connectors/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import type { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, InlineRow, PageFailure, TightStack } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { StatusMark } from "../ui/status/StatusMark";
import { WorkspacePending } from "../WorkspaceFeedback";
import GoogleConnectionSection from "./GoogleConnectionSection";
import GoogleDirectoryRunSection, { ADMIN_2SV_RULE_ID, COVERAGE_REASONS, googleTestRows } from "./GoogleDirectoryRunSection";
import GoogleRosterSection from "./GoogleRosterSection";
import GoogleScopeList from "./GoogleScopeList";
import { ConsentDrawer, RosterDecisionDrawer, type RosterDecisionTarget } from "./GoogleWorkspaceDrawers";
import { GOOGLE_SCOPES, isSelectedListRun } from "./transport";
import { reasonText, rosterAction } from "../test-catalog/display";
import { gapStep } from "../test-catalog/gapSteps";
import { ActionLink, Notice } from "../ui/layout";
import { TextLink } from "../ui/layout/TextLink";
import type { GoogleAdminCoverageReason, GoogleReadRefusal, GoogleWorkspaceStatus, NarrowedGoogleRecordedRun } from "./types";
import { useGoogleWorkspaceConnector } from "./useGoogleWorkspaceConnector";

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
  if (checked === 0) return connectorText("providers.googleWorkspace.noneConfirmed");
  return connectorText("providers.common.accountsCount", { count: checked, amount: connectorCount(checked) });
}

/** The Google APIs every collection reads. A project with one of them off usually has the others off too. */
const REQUIRED_APIS = [
  { service: "admin.googleapis.com", name: "Admin SDK API" },
  { service: "cloudidentity.googleapis.com", name: "Cloud Identity API" },
  { service: "chromemanagement.googleapis.com", name: "Chrome Management API" },
  { service: "chromepolicy.googleapis.com", name: "Chrome Policy API" },
] as const;

/** The page of Google's console that enables one API, in the project Google named when it named one. */
function enableApiHref(service: string, project: string | null): string {
  const page = `https://console.cloud.google.com/apis/library/${service}`;
  return project ? `${page}?project=${project}` : page;
}

/** Reads through a service account of its own, so what the notice says of the Google sign-in is not its reason. */
const ALERT_CENTER_RULE_ID = "google-workspace.alert-center-alerts-triaged";

/** Why the latest run could not decide, without the open differences, which are explained beside Review. */
function undecidedReasons(latest: NarrowedGoogleRecordedRun | null, status: GoogleWorkspaceStatus | null): readonly GoogleAdminCoverageReason[] {
  if (!latest || isSelectedListRun(latest) || latest.receipt.check.outcome === "passed") return [];
  // Keep the run reason once the roster changes.
  return latest.receipt.coverageReasons.filter((reason) =>
    reason !== "unconfirmed_roster" || !status?.roster.differences.length);
}

const isRefusedAs = (refusals: readonly GoogleReadRefusal[], kind: GoogleReadRefusal["kind"]) =>
  refusals.some((refusal) => refusal.kind === kind);

/**
 * Reasons that get no step of their own in the notice: a permission has it in its text and the people roster as the
 * notice's action, and an administrator difference is named only once none is left to review.
 */
const NO_OWN_STEP: ReadonlySet<GoogleAdminCoverageReason> = new Set(["missing_permission", "no_people_roster", "unconfirmed_roster"]);

/**
 * Whether `PageNotice` gives this reason of a test together with its step, so that the test does not repeat it.
 * Follows the order of its notices. Of the reasons in the run's notice, which are the administrator test's own, only a
 * refused read is one cause for every test: the others differ from test to test.
 */
function isExplainedByNotice(
  { refreshFailed, connector, revoked, status, latest, refusals }: {
    refreshFailed: boolean;
    connector: Connector | undefined;
    revoked: boolean;
    status: GoogleWorkspaceStatus | null;
    latest: NarrowedGoogleRecordedRun | null;
    refusals: readonly GoogleReadRefusal[];
  },
  row: ConnectorTestRow,
  reason: GoogleAdminCoverageReason,
): boolean {
  if (row.ruleId === ALERT_CENTER_RULE_ID || refreshFailed || collectionBlock(connector)) return false;
  // Some tests record refused access as a missing permission.
  if (revoked) return reason === "credential_refused" || reason === "missing_permission";
  const isCauseNamed = isRefusedAs(refusals, "api_disabled") || isRefusedAs(refusals, "not_authorized");
  if (status?.grant && status.missingScopes.length > 0) {
    // The notice names the scopes only, so a test that needs none of them, or a second cause, keeps its reason.
    return reason === "missing_permission" && !isCauseNamed
      && (row.permissions ?? []).some((scope) => status.missingScopes.includes(scope));
  }
  const reasons = undecidedReasons(latest, status);
  if (!reasons.includes(reason)) return false;
  if (reason === "missing_permission") return true;
  // A notice about refused reads names no other reason, and only a test's own row names the settings it misses.
  return row.ruleId === ADMIN_2SV_RULE_ID && !(isCauseNamed && reasons.includes("missing_permission"))
    && reason !== "setting_not_set" && reason !== "overlapping_settings";
}

/** The one notice the page shows (DESIGN.md pattern 18), most pressing first. */
function PageNotice({
  access,
  refreshFailed,
  loadedAt,
  connector,
  revoked,
  status,
  latest,
  refusals,
  onRefresh,
  onReconnect,
  reconnectDisabled,
}: {
  access: WorkspaceAccess;
  refreshFailed: boolean;
  loadedAt: string;
  connector: Connector | undefined;
  revoked: boolean;
  status: GoogleWorkspaceStatus | null;
  latest: NarrowedGoogleRecordedRun | null;
  /** What Google refused in the latest collection, with the cause it named. */
  refusals: readonly GoogleReadRefusal[];
  onRefresh: () => void;
  /** Opens Google's consent again; null when the member cannot start it. */
  onReconnect: (() => void) | null;
  reconnectDisabled: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const { t: steps } = useTranslation("security-operations");
  if (refreshFailed) {
    return (
      <PageFailure
        kind="refresh"
        title={t("providers.googleWorkspace.googleWorkspaceDataCouldNotBeRefreshed")}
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
        title={t("providers.googleWorkspace.googleNoLongerAcceptsTheStoredAccess")}
        description={t("providers.googleWorkspace.theScheduleStaysOnAndEachScheduledRun")}
      />
    );
  }
  if (status && status.grant && status.missingScopes.length > 0) {
    return (
      <Banner
        status="warning"
        title={t("providers.googleWorkspace.googleDidNotGrantEveryRequestedScope")}
        description={(
          <TightStack>
            <Text as="p">
              {t("providers.googleWorkspace.coverageStaysPartialAndAffectedTestsCannotPass")}
            </Text>
            <GoogleScopeList scopes={status.missingScopes} />
          </TightStack>
        )}
      />
    );
  }
  // The latest run could not decide: say why once, here, with the one step that fixes it.
  const reasons = undecidedReasons(latest, status);
  if (latest && reasons.length > 0) {
    // A consent given after this run already answers a refused scope: only a run read since then can ask again.
    const consentedSince = status?.grant ? Date.parse(status.grant.consentedAt) > Date.parse(latest.recordedAt) : false;
    const needsConsent = reasons.includes("missing_permission") && !consentedSince;
    // Google named the cause: say it, with the one step that answers it, instead of a general sentence.
    const disabled = reasons.includes("missing_permission") ? refusals.filter((refusal) => refusal.kind === "api_disabled") : [];
    const isUnauthorized = reasons.includes("missing_permission") && isRefusedAs(refusals, "not_authorized");
    const reconnectAccount = onReconnect
      ? <Button label={t("providers.common.reconnect")} variant="secondary" isDisabled={reconnectDisabled} onClick={onReconnect} />
      : undefined;
    if (disabled.length > 0) {
      const project = disabled.find((refusal) => refusal.project !== null)?.project ?? null;
      return (
        <Notice
          status="warning"
          title={t("providers.googleWorkspace.googleApisAreNotEnabled")}
          description={project
            ? t("providers.googleWorkspace.enableTheseApisInProjectThenRunAgain", { project })
            : t("providers.googleWorkspace.enableTheseApisThenRunAgain")}
        >
          <ContentStack>
            <TightStack>
              {REQUIRED_APIS.map((api) => (
                <Text as="p" key={api.service}>
                  <TextLink href={enableApiHref(api.service, project)} isExternalLink type="inherit" color="inherit">
                    {t("providers.googleWorkspace.enableApi", { api: api.name })}
                  </TextLink>
                </Text>
              ))}
            </TightStack>
            {isUnauthorized && (
              <TightStack>
                <Text as="p">{t("providers.googleWorkspace.connectAgainAsASuperAdmin")}</Text>
                {reconnectAccount && <InlineRow>{reconnectAccount}</InlineRow>}
              </TightStack>
            )}
          </ContentStack>
        </Notice>
      );
    }
    if (isUnauthorized) {
      return (
        <Notice
          status="warning"
          title={t("providers.googleWorkspace.theGoogleAccountMayNotReadThis")}
          description={t("providers.googleWorkspace.connectAgainAsASuperAdmin")}
          action={reconnectAccount}
        />
      );
    }
    const roster = reasons.includes("no_people_roster") ? rosterAction(access) : undefined;
    const reconnect = needsConsent ? reconnectAccount : undefined;
    const explain = (reason: GoogleAdminCoverageReason) => {
      const text = asSentence(reason === "no_people_roster" ? t("connectors.rosterConsequence") : COVERAGE_REASONS[reason]);
      return [
        // Some reasons say no more here than in the title.
        text === asSentence(reasonText([reason])) ? null : text,
        NO_OWN_STEP.has(reason) ? null : steps(gapStep(reason)),
      ];
    };
    return (
      <Notice
        status="warning"
        title={reasonText([...reasons])}
        description={(
          <Text as="span" color="secondary">
            {reasons.flatMap(explain).filter(Boolean).join(" ")}
          </Text>
        )}
        action={roster ? <InlineRow><ActionLink isFlush tone="accent" {...roster} />{reconnect}</InlineRow> : reconnect}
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
  const { t } = useTranslation("evidence-connectors");
  const {
    viewState,
    consentState,
    exportState,
    action,
    refresh,
    startConsent,
    exportRun,
    saveSchedule,
    requestRun,
    disableSchedule,
    decide,
    disconnect,
  } = useGoogleWorkspaceConnector(access, onAccessChange);
  const toast = useActionToast();
  const [consenting, setConsenting] = useState(false);
  const [suggestVendors, setSuggestVendors] = useState(false);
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

  const suggestsVendors = viewState.kind === "ready" && (viewState.status?.suggestsVendors ?? false);
  const openConsent = useCallback((suggested: boolean) => {
    setSuggestVendors(suggested);
    setConsenting(true);
  }, []);
  /** Asks again for what the connection has: only the drawer's choice or Vendor suggestions changes it. */
  const openSameConsent = useCallback(() => openConsent(suggestsVendors), [openConsent, suggestsVendors]);

  const storedGrant = viewState.kind === "ready" && Boolean(viewState.status?.grant);
  const removal = useConnectionRemoval(access, "google_workspace");
  // A sign-in belongs to the customer and the OAuth client it was given to: only a new client secret goes on with it.
  const credentials = useCredentialChange(access, "google_workspace", storedGrant, (keys) => {
    if (storedGrant && keys.some((key) => key !== "OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE")) openSameConsent();
  });

  if (viewState.kind === "loading") {
    return <WorkspacePending view="google-workspace" />;
  }

  if (viewState.kind === "demo_disabled") {
    return (
      <ConnectorScreen
        provider="google_workspace"
        setup={{ access, consequence: t("providers.googleWorkspace.googleWorkspaceCollectionsAndScheduledCollectionAreNot") }}
      />
    );
  }

  if (viewState.kind === "scope_unavailable") {
    return (
      <ConnectorScreen provider="google_workspace" denied="scope" />
    );
  }

  if (viewState.kind === "error") {
    return (
      <ConnectorScreen
        provider="google_workspace"
        failure={{
          title: t("providers.googleWorkspace.couldNotLoadGoogleWorkspace"),
          description: t("providers.googleWorkspace.theLatestCollectionCouldNotBeRetrievedTry"),
          onRetry: refresh,
        }}
      />
    );
  }

  const status = viewState.status;
  const notSetUp = status === null || consentState.kind === "unconfigured";
  const canStartConsent = !notSetUp;
  const hasLatest = viewState.latest !== null;

  if (notSetUp && !hasLatest) {
    const consequence = t("providers.googleWorkspace.googleWorkspaceTestsCannotRunUntilTheServer");
    return (
      <ConnectorScreen
        provider="google_workspace"
        setup={{ access, consequence }}
        notice={viewState.refreshFailed ? (
          <PageFailure
            kind="refresh"
            title={t("providers.googleWorkspace.googleWorkspaceDataCouldNotBeRefreshed")}
            loadedAt={viewState.loadedAt}
            onRetry={refresh}
          />
        ) : undefined}
      />
    );
  }

  const startingConsent = consentState.kind === "starting";
  const blocked = collectionBlock(viewState.connector) !== undefined;
  const runIncomplete = viewState.connector ? lastRunIncomplete(viewState.connector) : false;
  const canConnect = canStartConsent && !blocked;
  const unattended = status?.unattended === "available";
  const revoked = status !== null && status.health === "revoked" && status.grant === null;
  const schedule = status?.schedule ?? null;
  const scheduleEnabled = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const hasGrant = Boolean(status?.grant);
  const connected = hasGrant || hasLatest;
  const busy = action !== null;
  const runRequested = status?.runRequested ?? false;

  const canEnableSchedule = canConnect && unattended && hasGrant && !scheduleEnabled;
  const canEditSchedule = canConnect && unattended && hasGrant && scheduleEnabled;
  const canDisableSchedule = canConnect && unattended && scheduleEnabled;
  const canDisconnect = canConnect && hasGrant;

  const canRun = connected && !revoked;
  const headerActions: ConnectorActions = {
    label: t("providers.googleWorkspace.moreGoogleWorkspaceActions"),
    primary: !canStartConsent ? undefined : canRun ? {
      // Without a stored grant, running starts a new consent flow.
      label: hasGrant && unattended
        ? (hasLatest ? t("providers.common.runAgain") : t("providers.common.runNow"))
        : t("providers.googleWorkspace.signInAndRun"),
      disabled: blocked || busy || runRequested,
      start: hasGrant && unattended ? requestRun : openSameConsent,
    } : {
      label: revoked ? t("providers.common.reconnect") : t("providers.googleWorkspace.connectGoogleWorkspace"),
      disabled: blocked || busy,
      start: openSameConsent,
    },
    items: [
      ...(canEnableSchedule ? [{ label: t("providers.common.enableSchedule"), isDisabled: busy, onClick: openSchedule }] : []),
      ...(canEditSchedule ? [{ label: t("providers.common.editSchedule"), isDisabled: busy, onClick: openSchedule }] : []),
      ...(canDisableSchedule ? [{ label: t("providers.common.disableSchedule"), isDisabled: busy, onClick: () => disableSchedule(intervalHours) }] : []),
      ...((canEnableSchedule || canEditSchedule || canDisableSchedule) ? [{ type: "divider" as const }] : []),
      ...(credentials.items ?? []),
      ...(canDisconnect ? [
        { type: "divider" as const },
        { label: t("providers.common.disconnect"), variant: "destructive" as const, isDisabled: busy, onClick: openDisconnect },
      ] : []),
      // A stored sign-in is disconnected first, which withdraws it at Google.
      ...(hasGrant ? [] : removal.items(blocked, true) ?? []),
    ],
  };

  const target = currentTarget(reviewing, status);

  async function saveDecision(decision: "accept" | "exclude", reason: string) {
    if (!target) return;
    setDecisionError("");
    const userId = target.kind === "difference" ? target.difference.userId : target.entry.userId;
    const administrator = target.kind === "difference" ? target.difference.administrator : null;
    const shownRoles = administrator
      ? { superAdmin: administrator.superAdmin, delegated: administrator.delegated, viaGroup: administrator.viaGroup }
      : null;
    const failure = await decide(userId, decision, reason, shownRoles, target.kind === "excluded");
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
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.googleWorkspace.customer")}>
          {customerId ? <Identifier value={customerId} label={t("providers.googleWorkspace.googleCustomerID")} /> : t("providers.googleWorkspace.notReadYet")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.schedule")}>
          {!status || !unattended ? t("providers.googleWorkspace.notSetUp") : scheduleEnabled ? intervalText(intervalHours) : t("providers.common.off")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.latestRun")}>
          <InlineRow>
            {viewState.latest
              ? <DateText value={viewState.latest.recordedAt} withTime />
              : viewState.connector?.lastCompleteRunAt
                ? <DateText value={viewState.connector.lastCompleteRunAt} withTime />
                : t("providers.common.noRunYet")}
            {runIncomplete && viewState.latest && <StatusMark form="attention" label={connectorText("connectors.lastRunIncomplete")} />}
          </InlineRow>
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.nextRun")}>
          {blocked
            ? t("providers.common.stopped")
            : scheduleEnabled && schedule?.nextRunAt
              ? <DateText value={schedule.nextRunAt} withTime />
              : t("providers.common.notScheduled")}
        </MetadataListItem>
        {status && (
          <MetadataListItem label={t("providers.googleWorkspace.roster")}>{rosterSummary(status.roster)}</MetadataListItem>
        )}
      </Facts>
    </ContentStack>
  );

  const overlays = (
    <>
      {removal.dialog}
      {credentials.dialog}
      <ConsentDrawer
        isOpen={consenting && consentState.kind !== "unconfigured"}
        unattended={unattended}
        reconnecting={hasGrant || revoked}
        scopes={status?.requestedScopes ?? GOOGLE_SCOPES}
        suggestVendors={suggestVendors}
        busy={startingConsent}
        error={consentState.kind === "error" ? t("providers.googleWorkspace.googleCouldNotBeReachedToStartThe") : ""}
        onSuggestVendors={setSuggestVendors}
        onContinue={() => void startConsent(suggestVendors)}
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
          title={t("providers.googleWorkspace.disconnectGoogleWorkspace")}
          description={t("providers.googleWorkspace.openComplianceRevokesTheStoredTokenAtGoogle")}
          actionLabel={t("providers.common.disconnect")}
          isBusy={action === "disconnect"}
          error={disconnectError || undefined}
          onConfirm={() => void confirmDisconnect()}
        />
      </OverlayPresence>
    </>
  );

  return (
    <ConnectorScreen
      provider="google_workspace"
      status={viewState.connector
        ? runIncomplete
          // The Latest run fact names the incomplete run: the chip keeps to the connection's health.
          ? <ConnectorHealthText state={connectionState(viewState.connector).state} />
          : <ConnectionStateText connector={viewState.connector} />
        : <ConnectorHealthText state={status === null || consentState.kind === "unconfigured" ? "not_configured" : viewState.health} />}
      actions={headerActions}
      notice={(
        <PageNotice
          access={access}
          refreshFailed={viewState.refreshFailed}
          loadedAt={viewState.loadedAt}
          connector={viewState.connector}
          revoked={revoked}
          status={status}
          latest={viewState.latest}
          refusals={viewState.refusals}
          onRefresh={refresh}
          onReconnect={canConnect ? openSameConsent : null}
          reconnectDisabled={busy}
        />
      )}
      facts={facts}
      overlays={overlays}
      results={{
        rows: googleTestRows(viewState.latest),
        completeFor: "google_workspace",
        isReasonNamed: (row, reason) => isExplainedByNotice({ ...viewState, revoked }, row, reason),
        connection: { disconnected: blocked, running: runRequested, nextRunAt: scheduleEnabled ? schedule?.nextRunAt ?? null : null, latestRun: null },
      }}
    >
      {notSetUp && (
        <ContentStack as="section" aria-label={t("providers.googleWorkspace.newCollections")}>
          <NotSetUp
            capability={t("providers.googleWorkspace.newCollections")}
            headingLevel={2}
            consequence={t("providers.googleWorkspace.newGoogleWorkspaceCollectionsCannotStartUntilThe")}
            access={access}
          />
        </ContentStack>
      )}

      <GoogleDirectoryRunSection
        latest={viewState.latest}
        openDifferences={status?.roster.differences ?? []}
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
          onVendorSuggestions={canConnect && !busy ? openConsent : undefined}
        />
      )}
    </ConnectorScreen>
  );
}
