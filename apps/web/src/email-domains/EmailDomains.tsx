import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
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
import { formatDateTime } from "../ui/format";
import {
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

export const ADD_DOMAIN_BUTTON_ID = "add-email-domain";

const EMAIL_MARK = { kind: "connector", id: "email_domain" } as const;
const EMPTY_DOMAINS_DESCRIPTION = "Add a domain to check its public DNS records. No credentials needed.";
const SCHEDULE_SUBTITLE = "Every listed domain is read again after this many hours.";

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
  if (failed === 0 && insufficient === 0) return `${passed} of ${results.length} passed`;
  const parts: string[] = [];
  if (failed > 0) parts.push(`${failed} failed`);
  if (insufficient > 0) parts.push(`${insufficient} insufficient`);
  if (passed > 0) parts.push(`${passed} passed`);
  return parts.join(", ");
}

function differsFromLatestRun(checkedAt: string, latestRunAt: string | null): boolean {
  if (!latestRunAt) return true;
  return formatDateTime(checkedAt) !== formatDateTime(latestRunAt);
}

function DomainDetails({ domain, latestRunAt }: { domain: EmailDomain; latestRunAt: string | null }) {
  const mailSummary = domain.sendsMail ? "Sends mail" : "Does not send mail (parked)";
  const dnssecSummary = domain.dnssec ? `DNSSEC: ${dnssecText(domain.dnssec)}` : null;
  const dkimSummary = domain.sendsMail && domain.selectors.length > 0
    ? `Signing keys (DKIM): ${domain.selectors.join(", ")}`
    : null;
  const checkedSummary = !domain.lastCheckedAt
    ? "Not checked yet"
    : differsFromLatestRun(domain.lastCheckedAt, latestRunAt)
      ? <Fragment key="checked">Checked <DateText value={domain.lastCheckedAt} withTime /></Fragment>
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
  if (loadError) {
    return (
      <PageFailure
        kind="refresh"
        headingLevel={2}
        announcement="alert"
        title="The latest results could not be loaded."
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
        Some lookups of the last run failed or timed out. Affected checks read as insufficient evidence until a later run reads every record.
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
        label={`Actions for ${row.result.title} on ${row.domain}`}
        alignment="end"
        items={[
          { label: "View records", onClick: () => onOpen(row.domain, row.result) },
          { label: "Open test in catalog", href: testHref(row.result.ruleId) },
        ]}
      />
    </RowHoverActions>
  );
  const rowMeta = (row: TestRow) => {
    const showChecked = differsFromLatestRun(row.result.checkedAt, latestRunAt);
    const items = [
      multipleDomains ? row.domain : null,
      showChecked ? <Fragment key="checked">Checked <DateText value={row.result.checkedAt} withTime /></Fragment> : null,
    ].filter(Boolean);
    return items.length > 0 ? <InlineFacts items={items} /> : undefined;
  };
  const narrowColumns: TableColumn<TestRow>[] = [{
    key: "test",
    header: "Test",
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
          {row.result.description && <Text type="supporting" color="secondary">{row.result.description}</Text>}
          <InlineRow justify="between">
            <CheckResultBadge result={row.result.outcome as CheckResult} />
            {showChecked && (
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
      header: "Test",
      width: proportional(3, { minWidth: 0 }),
      renderCell: (row) => (
        <ItemLines
          lead={titleLink(row)}
          supporting={rowMeta(row)}
          body={row.result.description ? <Text type="supporting" color="secondary">{row.result.description}</Text> : undefined}
        />
      ),
    },
    {
      key: "result",
      header: "Result",
      width: proportional(1, { minWidth: CHECK_RESULT_COLUMN_WIDTH }),
      renderCell: (row) => <CheckResultBadge result={row.result.outcome as CheckResult} />,
    },
    {
      key: "actions",
      header: <VisuallyHidden>Actions</VisuallyHidden>,
      width: pixel(56),
      align: "end",
      renderCell: rowMenu,
    },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label="Email domain tests"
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
        label={`Actions for ${domain.name}`}
        alignment="end"
        isDisabled={busy}
        items={[
          { label: "Edit domain", onClick: () => onEdit(domain) },
          { type: "divider" as const },
          { label: "Remove domain", variant: "destructive" as const, onClick: () => onRemove(domain.name) },
        ]}
      />
    </RowHoverActions>
  );
  const narrowColumns: TableColumn<EmailDomain>[] = [{
    key: "name",
    header: "Domain",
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
      header: "Domain",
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
      header: "Latest state",
      width: proportional(1, { minWidth: CHECK_RESULT_COLUMN_WIDTH }),
      renderCell: (domain) => <DomainState domain={domain} />,
    },
    {
      key: "actions",
      header: <VisuallyHidden>Actions</VisuallyHidden>,
      width: pixel(56),
      align: "end",
      renderCell: menu,
    },
  ];
  return (
    <RegisterTable
      kind="records"
      aria-label="Email domains"
      data={domains}
      idKey="name"
      columns={columns}
      narrowColumns={narrowColumns}
      recentlySavedRowId={recentlySavedRowId}
      onRecentlySavedEnd={onRecentlySavedEnd}
    />
  );
}

export default function EmailDomains({ access, onAccessChange }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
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
  const runLabel = lastRun ? "Run again" : "Run now";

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
      if (outcome.message) toast.failed("The schedule could not be turned off. Try again.", { retry: () => void disableSchedule() });
      return;
    }
    toast.clearFailures();
    toast.done("Schedule turned off");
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
    toast.done(`${domain.name} listed`);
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
    toast.done(`${domain.name} saved`);
  }

  async function saveInterval(hours: number) {
    const outcome = await vm.setInterval(hours);
    if (isFailure(outcome)) {
      if (outcome.message) setDrawerError(outcome.message);
      return;
    }
    setDrawer(undefined);
    toast.done(schedule ? "Schedule saved" : "Schedule enabled");
  }

  async function remove(name: string) {
    const outcome = await vm.remove(name);
    if (isFailure(outcome)) {
      if (outcome.message) setRemoving({ name, error: outcome.message });
      return;
    }
    setRemoving(undefined);
    toast.done(`${name} removed`);
  }

  if (vm.status === "unavailable") {
    return (
      <Page type="connection" mark={EMAIL_MARK} description="" actions={null}>
        <PageFailure
          kind="denied"
          title="Email domains unavailable"
          headingLevel={2}
          description="Could not confirm operator access to this workspace."
          action={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }
  if (!state && vm.status === "loading") return <WorkspacePending view="email-domains" />;
  if (!state) {
    return (
      <Page type="connection" mark={EMAIL_MARK} description="" actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title="Email domains could not be loaded."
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
          subtitle={SCHEDULE_SUBTITLE}
          onSave={(hours) => void saveInterval(hours)}
          onClose={() => setDrawer(undefined)}
        />
      </OverlayPresence>
    </>
  );

  const addDomainAction = (
    <Button
      id={ADD_DOMAIN_BUTTON_ID}
      label="Add domain"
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
        description=""
        overlays={drawers}
      >
        <Region title="Domains">
          <EmptyState
            isCompact
            title="No email domains yet"
            headingLevel={3}
            description={EMPTY_DOMAINS_DESCRIPTION}
            actions={(
              <Button
                id={ADD_DOMAIN_BUTTON_ID}
                label="Add domain"
                variant="primary"
                isDisabled={vm.busy}
                onClick={() => openDrawer("add")}
              />
            )}
          />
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
      label="Email domains actions"
      items={[
        { label: "Edit schedule", isDisabled: vm.busy, onClick: () => openDrawer("schedule") },
        { label: "Disable schedule", isDisabled: vm.busy, onClick: () => void disableSchedule() },
      ]}
    />
  ) : undefined;

  const secondaryHeaderActions = !scheduleOn ? (
    <Button label="Enable schedule" variant="secondary" isDisabled={vm.busy} onClick={() => openDrawer("schedule")} />
  ) : headerMenu;

  const facts = (
    <Facts placement="page">
      <MetadataListItem label="Schedule">
        {schedule ? intervalText(schedule.intervalHours) : "Off"}
      </MetadataListItem>
      <MetadataListItem label="Latest run">
        {lastRun ? <DateText value={lastRun.finishedAt} withTime /> : "No run yet"}
      </MetadataListItem>
      {schedule && (
        <MetadataListItem label="Next run">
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
            title={`Remove ${activeRemoving.name}?`}
            description="The domain is no longer checked. Results already recorded stay in the evidence."
            actionLabel="Remove"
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
      description=""
      status={emailDomainsHeaderStatus(state)}
      primaryAction={!lastRun ? runButton : undefined}
      secondaryActions={!lastRun ? secondaryHeaderActions : undefined}
      actions={lastRun ? (
        <>
          {!scheduleOn && (
            <Button label="Enable schedule" variant="secondary" isDisabled={vm.busy} onClick={() => openDrawer("schedule")} />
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
        title="Tests"
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
      >
        {testRows.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="Not checked yet"
            description={running
              ? "Results appear here when the run ends."
              : "Choose Run now to read each listed domain."}
          />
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
        title="Domains"
        meta={state.domains.length === 1 ? "1 domain" : `${state.domains.length} domains`}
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
