import { ConnectorTestsRegion } from "../connectors/ConnectorTestsRegion";
import type { ConnectorActions } from "../connector-screen/ConnectorActions";
import { emailDomainFinding } from "../evidence/checkFinding";
import ConnectorScreen from "../connector-screen/ConnectorScreen";
import { connectorText } from "../connectors/connectorText";
import { CountedResult, useCountedRow, worstResult } from "../connectors/countedRows";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { Fragment, useCallback, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import type { ApiError } from "../shared/apiError";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatCount, formatDateTime } from "../ui/format";
import {
  EmptyState,
  Facts,
  InlineFacts,
  InlineRow,
  ItemLines,
  PageFailure,
  Region,
  RegisterTable,
  RowHoverActions,
  TightStack,
} from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { WorkspacePending } from "../WorkspaceFeedback";
import AddDomainDrawer from "./AddDomainDrawer";
import ResultDrawer from "./ResultDrawer";
import { domainResultRow } from "./domainResultRow";
import type { EmailDomain, EmailDomainResult, EmailDomains as EmailDomainsState } from "./transport";
import { dnssecText } from "./text";
import { isFailure, useEmailDomains } from "./useEmailDomains";
import { setupGuide } from "../connector-coverage/display";
import { SetupGuideLinks } from "../ui/GuideLinks";
import type { ConnectorTestRow } from "../connectors/connectorTestRow";
import { testTitle } from "../i18n/testTitles";

export const ADD_DOMAIN_BUTTON_ID = "add-email-domain";

const emptyDomainsDescriptionText = () => connectorText("providers.emailDomains.addADomainToCheckItsPublicDNS");
const scheduleSubtitleText = () => connectorText("providers.emailDomains.everyListedDomainIsReadAgainAfterThis");

type TestRow = {
  id: string;
  domain: string;
  result: EmailDomainResult;
};

function domainOutcomeSummary(rows: readonly ConnectorTestRow[]): string | undefined {
  if (rows.length === 0) return undefined;
  const count = (result: CheckResult) => rows.filter((row) => row.result === result).length;
  const [passed, failed, insufficient] = [count("passed"), count("failed"), count("insufficient_evidence")];
  if (failed === 0 && insufficient === 0) return connectorText("providers.emailDomains.ofPassed", { v0: passed, v1: rows.length });
  const parts: string[] = [];
  if (failed > 0) parts.push(connectorText("providers.common.failed2", { v0: failed }));
  if (insufficient > 0) parts.push(connectorText("providers.common.insufficient", { v0: insufficient }));
  if (passed > 0) parts.push(connectorText("providers.common.passed2", { v0: passed }));
  return parts.join(", ");
}

function differsFromLatestRun(checkedAt: string, latestRunAt: string | null): boolean {
  if (!latestRunAt) return true;
  return formatDateTime(checkedAt) !== formatDateTime(latestRunAt);
}

function DomainDetails({ domain, latestRunAt }: { domain: EmailDomain; latestRunAt: string | null }) {
  const { t } = useTranslation("evidence-connectors");
  const mailSummary = domain.sendsMail ? t("providers.emailDomains.sendsMail") : t("providers.emailDomains.doesNotSendMailParked");
  const dnssecSummary = domain.dnssec ? t("providers.emailDomains.dnssec", { v0: dnssecText(domain.dnssec) }) : null;
  const dkimSummary = domain.sendsMail && domain.selectors.length > 0
    ? t("providers.emailDomains.signingKeysDKIM", { v0: domain.selectors.join(", ") })
    : null;
  const checkedSummary = !domain.lastCheckedAt
    ? t("providers.common.notCheckedYet2")
    : differsFromLatestRun(domain.lastCheckedAt, latestRunAt)
      ? <Fragment key="checked">{t("providers.common.checked")} <DateText value={domain.lastCheckedAt} withTime /></Fragment>
      : null;
  return (
    <InlineFacts items={[mailSummary, dnssecSummary, dkimSummary, checkedSummary]} />
  );
}

/** A domain's most pressing result, by the results the rows above still count. */
function DomainState({ domain }: { domain: EmailDomain }) {
  const judge = useCountedRow();
  const rows = domain.results.map((item) => judge(domainResultRow(domain.name, item)));
  const needed = rows.filter((row) => !row.isUncounted);
  const shown = needed.length > 0 ? needed : rows;
  const result = worstResult(shown.map((row) => row.result)) ?? "not_run";
  // While nobody can say what counts, a failure stays named and the rest is withheld.
  const isKept = result === "failed" || result === "insufficient_evidence";
  const withheld = isKept ? undefined : shown.find((row) => row.status !== undefined);
  const lead = withheld ?? shown.find((row) => row.result === result);
  const summary = withheld ? undefined : domainOutcomeSummary(shown);
  return (
    <TightStack>
      {lead ? <CountedResult row={lead} /> : <CheckResultBadge result="not_run" />}
      {summary && <Text type="supporting" color="secondary">{summary}</Text>}
    </TightStack>
  );
}

function emailDomainsHeaderStatus(state: EmailDomainsState) {
  if (!state.lastRun) return undefined;
  return <ConnectorHealthText state={state.lastRun.complete ? "verified" : "degraded"} />;
}

/** The one notice the page shows (DESIGN.md pattern 18), most pressing first. */
function PageNotice({
  loadError,
  actionError,
  isExample,
  onRetry,
}: {
  loadError: boolean;
  actionError: string;
  /** Every result is example data, which is said once for them all. */
  isExample: boolean;
  onRetry: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  if (loadError) {
    return (
      <PageFailure
        kind="refresh"
        headingLevel={2}
        announcement="alert"
        title={t("providers.emailDomains.theLatestResultsCouldNotBeLoaded")}
        onRetry={onRetry}
      />
    );
  }
  if (actionError) {
    return <Banner status="error" role="alert" title={actionError} />;
  }
  return isExample ? <Text as="p" color="secondary">{t("providers.emailDomains.exampleRun")}</Text> : null;
}

/** Each domain's tests; a row opens the DNS records its result was read from. */
function domainTestRows(
  rows: readonly TestRow[],
  hasManyDomains: boolean,
  onOpen: (domain: string, result: EmailDomainResult) => void,
): ConnectorTestRow[] {
  return rows.map(({ id, domain, result }) => ({
    id,
    ruleId: result.ruleId,
    targetId: domain,
    title: result.title,
    facts: hasManyDomains ? [domain] : [],
    result: result.outcome as CheckResult,
    coverage: result.coverage === "partial" ? "partial" : null,
    checkedAt: result.checkedAt,
    checkId: null,
    openRecords: () => onOpen(domain, result),
    finding: result.outcome === "failed" && !result.description.endsWith(result.statement)
      ? emailDomainFinding({ ...result, rule: result.statement })?.text
      : undefined,
    menu: (
      <MoreMenu
        label={connectorText("providers.emailDomains.actionsForOn", { v0: testTitle(result.title), v1: domain })}
        alignment="end"
        items={[
          { label: connectorText("providers.emailDomains.viewRecords"), onClick: () => onOpen(domain, result) },
          { label: connectorText("providers.emailDomains.openTestInCatalog"), href: testHref(result.ruleId) },
        ]}
      />
    ),
  }));
}

function DomainsTable({
  domains,
  latestRunAt,
  busy,
  onEdit,
  onRemove,
  recentlySavedRowId,
  onRecentlySavedEnd,
}: {
  domains: readonly EmailDomain[];
  latestRunAt: string | null;
  busy: boolean;
  onEdit: (domain: EmailDomain) => void;
  onRemove: (name: string) => void;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const domainLink = (domain: EmailDomain) => (
    <Link
      color="inherit"
      weight="semibold"
      isDisabled={busy}
      onClick={() => onEdit(domain)}
    >
      {domain.name}
    </Link>
  );
  const menu = (domain: EmailDomain) => (
    <RowHoverActions>
      <MoreMenu
        label={t("providers.common.actionsFor", { v0: domain.name })}
        alignment="end"
        isDisabled={busy}
        items={[
          { label: t("providers.emailDomains.editDomain"), onClick: () => onEdit(domain) },
          { type: "divider" as const },
          { label: t("providers.emailDomains.removeDomain"), variant: "destructive" as const, onClick: () => onRemove(domain.name) },
        ]}
      />
    </RowHoverActions>
  );
  const narrowColumns: TableColumn<EmailDomain>[] = [{
    key: "name",
    header: t("providers.emailDomains.domain"),
    width: proportional(1),
    renderCell: (domain) => (
      <TightStack>
        <InlineRow justify="between" vAlign="start" wrap="nowrap" fill="start">
          <TightStack>
            {domainLink(domain)}
            <DomainDetails domain={domain} latestRunAt={latestRunAt} />
          </TightStack>
          {menu(domain)}
        </InlineRow>
        <DomainState domain={domain} />
      </TightStack>
    ),
  }];
  const columns: TableColumn<EmailDomain>[] = [
    {
      key: "name",
      header: t("providers.emailDomains.domain"),
      width: proportional(3, { minWidth: 0 }),
      renderCell: (domain) => (
        <ItemLines
          lead={domainLink(domain)}
          supporting={<DomainDetails domain={domain} latestRunAt={latestRunAt} />}
        />
      ),
    },
    {
      key: "state",
      header: t("providers.emailDomains.latestState"),
      width: proportional(1, { minWidth: CHECK_RESULT_COLUMN_WIDTH }),
      renderCell: (domain) => <DomainState domain={domain} />,
    },
    {
      key: "actions",
      header: <VisuallyHidden>{t("providers.common.actions")}</VisuallyHidden>,
      width: pixel(56),
      align: "end",
      renderCell: menu,
    },
  ];
  return (
    <RegisterTable
      kind="records"
      aria-label={t("providers.emailDomains.emailDomains")}
      data={domains}
      idKey="name"
      columns={columns}
      narrowColumns={narrowColumns}
      recentlySavedRowId={recentlySavedRowId}
      onRecentlySavedEnd={onRecentlySavedEnd}
    />
  );
}

export default function EmailDomains({ access }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const vm = useEmailDomains(access);
  const vmRef = useRef(vm);
  vmRef.current = vm;
  const toast = useActionToast();
  const [drawer, setDrawer] = useState<"add" | "edit" | "schedule">();
  const [editing, setEditing] = useState<EmailDomain>();
  const [drawerError, setDrawerError] = useState("");
  const [error, setError] = useState("");
  const [removing, setRemoving] = useState<{ name: string; error: string }>();
  const [opened, setOpened] = useState<{ domain: string; result: EmailDomainResult }>();
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(access.workspaceId);

  const state = vm.state;
  const schedule = state?.schedule ?? null;
  const hasDomains = (state?.domains.length ?? 0) > 0;
  const running = state?.running === true;
  const lastRun = state?.lastRun ?? null;
  const runLabel = lastRun ? t("providers.common.runAgain") : t("providers.common.runNow");

  const openDrawer = useCallback((kind: "add" | "edit" | "schedule") => {
    toast.clearFailures();
    setDrawerError("");
    setDrawer(kind);
  }, [toast]);

  const openEdit = useCallback((domain: EmailDomain) => {
    setEditing(domain);
    openDrawer("edit");
  }, [openDrawer]);

  const runNow = useCallback(async () => {
    setError("");
    const outcome = await vmRef.current.run();
    if (isFailure(outcome)) {
      if (outcome.message) setError(outcome.message);
    }
  }, []);

  const disableSchedule = useCallback(async () => {
    const outcome = await vmRef.current.clearSchedule();
    if (isFailure(outcome)) {
      if (outcome.message) toast.failed(t("providers.common.theScheduleCouldNotBeTurnedOffTry"), { retry: () => void disableSchedule() });
      return;
    }
    toast.clearFailures();
    toast.done(t("providers.common.scheduleTurnedOff"));
  }, [toast]);

  async function add(domain: { name: string; sendsMail: boolean; selectors: string[] }) {
    setDrawerError("");
    const outcome = await vm.add(domain);
    if (isFailure(outcome)) {
      if (outcome.message) setDrawerError(outcome.message);
      return;
    }
    setDrawer(undefined);
    markSaved(domain.name);
    toast.done(t("providers.emailDomains.listed", { v0: domain.name }));
  }

  async function update(domain: { name: string; sendsMail: boolean; selectors: string[] }) {
    setDrawerError("");
    const outcome = await vm.update(domain);
    if (isFailure(outcome)) {
      if (outcome.message) setDrawerError(outcome.message);
      return;
    }
    setDrawer(undefined);
    markSaved(domain.name);
    toast.done(t("providers.common.saved", { v0: domain.name }));
  }

  async function saveInterval(hours: number) {
    const outcome = await vm.setInterval(hours);
    if (isFailure(outcome)) {
      if (outcome.message) setDrawerError(outcome.message);
      return;
    }
    setDrawer(undefined);
    toast.done(schedule ? t("providers.common.scheduleSaved") : t("providers.emailDomains.scheduleEnabled"));
  }

  async function remove(name: string) {
    const outcome = await vm.remove(name);
    if (isFailure(outcome)) {
      if (outcome.message) setRemoving({ name, error: outcome.message });
      return;
    }
    setRemoving(undefined);
    toast.done(t("providers.emailDomains.removed2", { v0: name }));
  }

  if (vm.status === "unavailable") {
    return (
      <ConnectorScreen provider="email_domain" denied="scope" />
    );
  }
  if (!state && vm.status === "loading") return <WorkspacePending view="email-domains" />;
  if (!state) {
    return (
      <ConnectorScreen
        provider="email_domain"
        failure={{ title: t("providers.emailDomains.emailDomainsCouldNotBeLoaded"), onRetry: () => void vm.reload() }}
      />
    );
  }

  const scheduleOn = schedule !== null;

  const drawers = (
    <>
      <AddDomainDrawer
        isOpen={drawer === "add"}
        busy={vm.busy}
        error={drawerError}
        onSave={(domain) => void add(domain)}
        onClose={() => setDrawer(undefined)}
      />
      <AddDomainDrawer
        isOpen={drawer === "edit"}
        initial={editing}
        busy={vm.busy}
        error={drawerError}
        onSave={(domain) => void update(domain)}
        onClose={() => setDrawer(undefined)}
      />
      <OverlayPresence value={drawer === "schedule"}>
        <ScheduleDialog
          enabled={schedule !== null}
          intervalHours={schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS}
          busy={vm.busy}
          error={drawerError}
          subtitle={scheduleSubtitleText()}
          onSave={(hours) => void saveInterval(hours)}
          onClose={() => setDrawer(undefined)}
        />
      </OverlayPresence>
    </>
  );

  const addDomainAction = (
    <Button
      id={ADD_DOMAIN_BUTTON_ID}
      label={t("providers.emailDomains.addDomain")}
      variant="secondary"
      isDisabled={vm.busy}
      onClick={() => openDrawer("add")}
    />
  );

  if (!hasDomains) {
    return (
      <ConnectorScreen
        provider="email_domain"
        overlays={drawers}
      >
        <Region title={t("providers.emailDomains.domains2")}>
          <EmptyState
            variant="first-use"
            placement="region"
            hint={emptyDomainsDescriptionText()}
            action={(
              <>
                <Button
                  id={ADD_DOMAIN_BUTTON_ID}
                  label={t("providers.emailDomains.addDomain")}
                  variant="primary"
                  isDisabled={vm.busy}
                  onClick={() => openDrawer("add")}
                />
                <SetupGuideLinks isFlush guide={setupGuide("email_domain")} />
              </>
            )}
          >
            {t("providers.emailDomains.noEmailDomainsYet")}
          </EmptyState>
        </Region>
      </ConnectorScreen>
    );
  }

  const headerActions: ConnectorActions = {
    label: t("providers.emailDomains.emailDomainsActions"),
    primary: { label: runLabel, loading: running || vm.busy, disabled: running || vm.busy, start: () => void runNow() },
    schedule: {
      enabled: scheduleOn,
      editDisabled: vm.busy,
      disableDisabled: vm.busy,
      edit: () => openDrawer("schedule"),
      disable: () => void disableSchedule(),
    },
    items: [],
  };

  const facts = (
    <Facts placement="page">
      <MetadataListItem label={t("providers.common.schedule")}>
        {schedule ? intervalText(schedule.intervalHours) : t("providers.common.off")}
      </MetadataListItem>
      <MetadataListItem label={t("providers.common.latestRun")}>
        {lastRun ? <DateText value={lastRun.finishedAt} withTime /> : t("providers.common.noRunYet")}
      </MetadataListItem>
      {schedule && (
        <MetadataListItem label={t("providers.common.nextRun")}>
          <DateText value={schedule.nextRunAt} withTime />
        </MetadataListItem>
      )}
    </Facts>
  );

  const testRows: TestRow[] = state.domains.flatMap((domain) =>
    domain.results.map((result) => ({ id: `${domain.name}:${result.ruleId}`, domain: domain.name, result })),
  );

  // The approval example seeds each description with the same note and the rule's own statement.
  // Keep individual descriptions for mixed runs and for any result with additional detail.
  const exampleRun = testRows.length > 0 && testRows.every(({ result }) =>
    result.description === `Example run on synthetic data. ${result.statement}`
    && result.observations.some((observation) => observation.source === "Example data"),
  );

  const overlays = (
    <>
      {drawers}
      <OverlayPresence value={removing}>
        {(activeRemoving) => (
          <ConfirmDialog
            onClose={() => setRemoving(undefined)}
            title={t("providers.emailDomains.remove", { v0: activeRemoving.name })}
            description={t("providers.emailDomains.theDomainIsNoLongerCheckedResultsAlready")}
            actionLabel={t("providers.emailDomains.remove2")}
            isBusy={vm.busy}
            error={activeRemoving.error || undefined}
            onConfirm={() => void remove(activeRemoving.name)}
          />
        )}
      </OverlayPresence>
    </>
  );

  return (
    <ConnectorScreen
      provider="email_domain"
      status={emailDomainsHeaderStatus(state)}
      actions={headerActions}
      notice={(
        <PageNotice
          loadError={vm.status === "error"}
          actionError={error}
          isExample={exampleRun}
          onRetry={() => void vm.reload()}
        />
      )}
      facts={facts}
      overlays={overlays}
      results={testRows.length > 0 ? {
        rows: domainTestRows(testRows, state.domains.length > 1, (domain, result) => setOpened({ domain, result })),
        connection: { disconnected: false, running, nextRunAt: schedule?.nextRunAt ?? null, latestRun: null },
        gap: lastRun && !lastRun.complete ? t("providers.emailDomains.someLookupsOfTheLastRunFailedOr") : null,
      } : undefined}
    >
      {/* Inside the results, so that it judges the opened one as the rows do. */}
      <ResultDrawer
        domain={opened?.domain}
        result={opened?.result}
        exampleNoteShownInList={exampleRun && testRows.some(({ result }) => result === opened?.result)}
        onClose={() => setOpened(undefined)}
      />
      {testRows.length === 0 && (
        <ConnectorTestsRegion running={running}>
          <EmptyState
            variant="first-use"
            placement="region"
            hint={running
              ? t("providers.emailDomains.resultsAppearHereWhenTheRunEnds")
              : t("providers.emailDomains.chooseRunNowToReadEachListedDomain")}
          >
            {t("providers.common.notCheckedYet2")}
          </EmptyState>
        </ConnectorTestsRegion>
      )}

      <Region
        title={t("providers.emailDomains.domains2")}
        meta={t("providers.emailDomains.domainsCount", { count: state.domains.length, amount: formatCount(state.domains.length) })}
        actions={addDomainAction}
      >
        <DomainsTable
          domains={state.domains}
          latestRunAt={lastRun?.finishedAt ?? null}
          busy={vm.busy}
          onEdit={openEdit}
          onRemove={(name) => setRemoving({ name, error: "" })}
          recentlySavedRowId={recentlySavedRowId}
          onRecentlySavedEnd={clearSaved}
        />
      </Region>
    </ConnectorScreen>
  );
}
