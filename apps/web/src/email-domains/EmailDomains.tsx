import { connectorText } from "../connectors/connectorText";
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
import { DateText, RelativeTime } from "../ui/DateText";
import { protoVariant } from "../ui/proto";
import { useActionToast } from "../ui/feedback";
import { formatCount, formatDateTime } from "../ui/format";
import {
  EmptyState,
  Facts,
  InlineFacts,
  InlineRow,
  ItemLines,
  Page,
  PageFailure,
  PageHeaderMenu,
  Region,
  RegisterTable,
  RowHoverActions,
  TightStack,
} from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import AddDomainDrawer from "./AddDomainDrawer";
import ResultDrawer from "./ResultDrawer";
import type { EmailDomain, EmailDomainResult, EmailDomains as EmailDomainsState } from "./transport";
import { dnssecText } from "./text";
import { isFailure, useEmailDomains } from "./useEmailDomains";
import { PageUnavailable } from "../routes/ViewUnavailable";

export const ADD_DOMAIN_BUTTON_ID = "add-email-domain";

const EMAIL_MARK = { kind: "connector", id: "email_domain" } as const;
const emptyDomainsDescriptionText = () => connectorText("providers.emailDomains.addADomainToCheckItsPublicDNS");
const scheduleSubtitleText = () => connectorText("providers.emailDomains.everyListedDomainIsReadAgainAfterThis");

type TestRow = {
  id: string;
  domain: string;
  result: EmailDomainResult;
};

/** The most pressing outcome among a domain's results, so failures surface first. */
function domainOutcome(results: readonly EmailDomainResult[]): CheckResult {
  if (results.length === 0) return "not_run";
  if (results.some((item) => item.outcome === "failed")) return "failed";
  if (results.some((item) => item.outcome === "insufficient_evidence")) return "insufficient_evidence";
  if (results.some((item) => item.outcome === "passed")) return "passed";
  return "not_applicable";
}

function domainOutcomeSummary(results: readonly EmailDomainResult[]): string | undefined {
  if (results.length === 0) return undefined;
  const passed = results.filter((item) => item.outcome === "passed").length;
  const failed = results.filter((item) => item.outcome === "failed").length;
  const insufficient = results.filter((item) => item.outcome === "insufficient_evidence").length;
  if (failed === 0 && insufficient === 0) return connectorText("providers.emailDomains.ofPassed", { v0: passed, v1: results.length });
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

function DomainState({ domain }: { domain: EmailDomain }) {
  const outcome = domainOutcome(domain.results);
  const summary = domainOutcomeSummary(domain.results);
  return (
    <TightStack>
      <CheckResultBadge result={outcome} />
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
  lastRun,
  onRetry,
}: {
  loadError: boolean;
  actionError: string;
  lastRun: EmailDomainsState["lastRun"];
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
  if (lastRun && !lastRun.complete) {
    return (
      <Text as="p" color="secondary" role="status">
        {t("providers.emailDomains.someLookupsOfTheLastRunFailedOr")}
      </Text>
    );
  }
  return null;
}

function TestsTable({
  rows,
  multipleDomains,
  latestRunAt,
  onOpen,
}: {
  rows: readonly TestRow[];
  multipleDomains: boolean;
  latestRunAt: string | null;
  onOpen: (domain: string, result: EmailDomainResult) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const proto = protoVariant("oc-proto-emaildomains");
  const describe = (row: TestRow) => proto === "b" || !row.result.description ? undefined : <Text type="supporting" color="secondary" maxLines={proto === "a" ? 1 : undefined}>{row.result.description}</Text>;
  const titleLink = (row: TestRow) => (
    <Link
      href={testHref(row.result.ruleId)}
      color="inherit"
      weight="semibold"
      onClick={(event) => {
        if (!isPlainLinkClick(event)) return;
        event.preventDefault();
        onOpen(row.domain, row.result);
      }}
    >
      {row.result.title}
    </Link>
  );
  const rowMenu = (row: TestRow) => (
    <RowHoverActions>
      <MoreMenu
        label={t("providers.emailDomains.actionsForOn", { v0: row.result.title, v1: row.domain })}
        alignment="end"
        items={[
          { label: t("providers.emailDomains.viewRecords"), onClick: () => onOpen(row.domain, row.result) },
          { label: t("providers.emailDomains.openTestInCatalog"), href: testHref(row.result.ruleId) },
        ]}
      />
    </RowHoverActions>
  );
  const rowMeta = (row: TestRow) => {
    const showChecked = differsFromLatestRun(row.result.checkedAt, latestRunAt);
    const items = [
      multipleDomains ? row.domain : null,
      showChecked ? <Fragment key="checked">{t("providers.common.checked")} <DateText value={row.result.checkedAt} withTime /></Fragment> : null,
    ].filter(Boolean);
    return items.length > 0 ? <InlineFacts items={items} /> : undefined;
  };
  const narrowColumns: TableColumn<TestRow>[] = [{
    key: "test",
    header: t("providers.common.test"),
    width: proportional(1),
    renderCell: (row) => {
      const showChecked = differsFromLatestRun(row.result.checkedAt, latestRunAt);
      return (
        <TightStack>
          <InlineRow justify="between" vAlign="start">
            <TightStack>
              {titleLink(row)}
              {multipleDomains && <Text type="supporting" color="secondary">{row.domain}</Text>}
            </TightStack>
            {rowMenu(row)}
          </InlineRow>
          {describe(row)}
          <InlineRow justify="between">
            <CheckResultBadge result={row.result.outcome as CheckResult} />
            {proto && <Text type="supporting" color="secondary" hasTabularNumbers><RelativeTime value={row.result.checkedAt} isCompact /></Text>}
            {!proto && showChecked && (
              <Text type="supporting" color="secondary" hasTabularNumbers>
                <DateText value={row.result.checkedAt} withTime />
              </Text>
            )}
          </InlineRow>
        </TightStack>
      );
    },
  }];
  const columns: TableColumn<TestRow>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(3, { minWidth: 0 }),
      renderCell: (row) => (
        <ItemLines
          lead={titleLink(row)}
          supporting={rowMeta(row)}
          body={describe(row)}
        />
      ),
    },
    {
      key: "result",
      header: t("providers.common.result"),
      width: proportional(1, { minWidth: CHECK_RESULT_COLUMN_WIDTH }),
      renderCell: (row) => <CheckResultBadge result={row.result.outcome as CheckResult} />,
    },
    ...(proto ? [{
      key: "checked",
      header: t("providers.common.checked"),
      width: pixel(104),
      align: "end" as const,
      renderCell: (row: TestRow) => <Text type="supporting" color="secondary" hasTabularNumbers><RelativeTime value={row.result.checkedAt} isCompact /></Text>,
    }] : []),
    {
      key: "actions",
      header: <VisuallyHidden>{t("providers.common.actions")}</VisuallyHidden>,
      width: pixel(56),
      align: "end",
      renderCell: rowMenu,
    },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.emailDomains.emailDomainTests")}
      data={rows}
      idKey="id"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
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
        <InlineRow justify="between" vAlign="start">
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
      <Page type="connection" mark={EMAIL_MARK} actions={null}>
        <PageUnavailable />
      </Page>
    );
  }
  if (!state && vm.status === "loading") return <WorkspacePending view="email-domains" />;
  if (!state) {
    return (
      <Page type="connection" mark={EMAIL_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("providers.emailDomains.emailDomainsCouldNotBeLoaded")}
          onRetry={() => void vm.reload()}
        />
      </Page>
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
      <Page
        type="connection"
        mark={EMAIL_MARK}
        overlays={drawers}
      >
        <Region title={t("providers.emailDomains.domains2")}>
          <EmptyState
            variant="first-use"
            placement="region"
            hint={emptyDomainsDescriptionText()}
            action={(
              <Button
                id={ADD_DOMAIN_BUTTON_ID}
                label={t("providers.emailDomains.addDomain")}
                variant="primary"
                isDisabled={vm.busy}
                onClick={() => openDrawer("add")}
              />
            )}
          >
            {t("providers.emailDomains.noEmailDomainsYet")}
          </EmptyState>
        </Region>
      </Page>
    );
  }

  const runButton = (
    <Button
      label={runLabel}
      variant={lastRun ? "secondary" : "primary"}
      isLoading={running || vm.busy}
      isDisabled={running || vm.busy}
      onClick={() => void runNow()}
    />
  );

  const headerMenu = scheduleOn ? (
    <PageHeaderMenu
      label={t("providers.emailDomains.emailDomainsActions")}
      items={[
        { label: t("providers.common.editSchedule"), isDisabled: vm.busy, onClick: () => openDrawer("schedule") },
        { label: t("providers.common.disableSchedule"), isDisabled: vm.busy, onClick: () => void disableSchedule() },
      ]}
    />
  ) : undefined;

  const secondaryHeaderActions = !scheduleOn ? (
    <Button label={t("providers.common.enableSchedule")} variant="secondary" isDisabled={vm.busy} onClick={() => openDrawer("schedule")} />
  ) : headerMenu;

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

  const overlays = (
    <>
      {drawers}
      <ResultDrawer domain={opened?.domain} result={opened?.result} onClose={() => setOpened(undefined)} />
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

  const testRows: TestRow[] = state.domains.flatMap((domain) =>
    domain.results.map((result) => ({ id: `${domain.name}:${result.ruleId}`, domain: domain.name, result })),
  );

  return (
    <Page
      type="connection"
      mark={EMAIL_MARK}
      status={emailDomainsHeaderStatus(state)}
      primaryAction={!lastRun ? runButton : undefined}
      secondaryActions={!lastRun ? secondaryHeaderActions : undefined}
      actions={lastRun ? (
        <>
          {!scheduleOn && (
            <Button label={t("providers.common.enableSchedule")} variant="secondary" isDisabled={vm.busy} onClick={() => openDrawer("schedule")} />
          )}
          {runButton}
          {headerMenu}
        </>
      ) : undefined}
      notice={(
        <PageNotice
          loadError={vm.status === "error"}
          actionError={error}
          lastRun={lastRun}
          onRetry={() => void vm.reload()}
        />
      )}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title={t("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
      >
        {testRows.length === 0 ? (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={running
              ? t("providers.emailDomains.resultsAppearHereWhenTheRunEnds")
              : t("providers.emailDomains.chooseRunNowToReadEachListedDomain")}
          >
            {t("providers.common.notCheckedYet2")}
          </EmptyState>
        ) : (
          <TestsTable
            rows={testRows}
            multipleDomains={state.domains.length > 1}
            latestRunAt={lastRun?.finishedAt ?? null}
            onOpen={(domain, result) => setOpened({ domain, result })}
          />
        )}
      </Region>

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
    </Page>
  );
}
