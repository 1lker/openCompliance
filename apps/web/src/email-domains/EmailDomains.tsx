import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { connectionHeaderLinks } from "../connectors/connectionMenu";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import type { ApiError } from "../shared/apiError";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  Facts,
  InlineRow,
  Page,
  PageFailure,
  PageHeaderMenu,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import AddDomainDrawer from "./AddDomainDrawer";
import ResultDrawer from "./ResultDrawer";
import type { EmailDomain, EmailDomainResult, EmailDomains as EmailDomainsState } from "./transport";
import { dnssecText, emailDomainsHealth, resolverLabel } from "./text";
import { isFailure, useEmailDomains } from "./useEmailDomains";

export const ADD_DOMAIN_BUTTON_ID = "add-email-domain";

const EMAIL_MARK = { kind: "connector", id: "email_domain" } as const;
const PAGE_DESCRIPTION = "Checks senders, signing and spoofing rules (SPF, DKIM, DMARC).";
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
  return parts.join(" · ");
}

function domainSupporting(domain: EmailDomain): string {
  const parts = [
    domain.sendsMail ? "Sends mail" : "Does not send mail (parked)",
    domain.sendsMail ? `Signing keys (DKIM): ${domain.selectors.length > 0 ? domain.selectors.join(", ") : "None set"}` : null,
    domain.dnssec ? `DNSSEC: ${dnssecText(domain.dnssec)}` : null,
  ];
  return parts.filter(Boolean).join(" · ");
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

/** The one notice the page shows (DESIGN.md pattern 18), most pressing first. */
function PageNotice({
  loadError,
  actionError,
  running,
  lastRun,
  onRetry,
}: {
  loadError: boolean;
  actionError: string;
  running: boolean;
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
  if (running) {
    return <Banner status="info" role="status" title="A run is in progress. Results update here when it ends." />;
  }
  if (lastRun && !lastRun.complete) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Some lookups of the last run failed or timed out."
        description="A result that rests on a failed lookup reads as insufficient evidence, never as a pass. Run again to retry."
      />
    );
  }
  return null;
}

function TestsTable({
  rows,
  multipleDomains,
  onOpen,
}: {
  rows: readonly TestRow[];
  multipleDomains: boolean;
  onOpen: (domain: string, result: EmailDomainResult) => void;
}) {
  const narrowColumns: TableColumn<TestRow>[] = [{
    key: "test",
    header: "Test",
    width: proportional(1),
    renderCell: (row) => {
      const record = row.result.observations[0];
      return (
        <TightStack>
          <Link href={testHref(row.result.ruleId)} hasUnderline>{row.result.title}</Link>
          <Text type="supporting" color="secondary">
            {multipleDomains && <>{row.domain} · </>}
            <DateText value={row.result.checkedAt} withTime />
          </Text>
          {record && <Text type="supporting" color="secondary">{record.label}: {record.detail}</Text>}
          <InlineRow justify="between">
            <CheckResultBadge result={row.result.outcome as CheckResult} />
            <Button
              label="Records"
              aria-label={`Records for ${row.result.title} on ${row.domain}`}
              variant="ghost"
              onClick={() => onOpen(row.domain, row.result)}
            />
          </InlineRow>
        </TightStack>
      );
    },
  }];
  const columns: TableColumn<TestRow>[] = [
    {
      key: "test",
      header: "Test",
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => {
        const record = row.result.observations[0];
        return (
          <TightStack>
            <InlineRow>
              <Link href={testHref(row.result.ruleId)} hasUnderline>{row.result.title}</Link>
              {multipleDomains && <Text type="supporting" color="secondary">{row.domain}</Text>}
            </InlineRow>
            {record && <Text type="supporting" color="secondary">{record.label}: {record.detail}</Text>}
          </TightStack>
        );
      },
    },
    {
      key: "result",
      header: "Result",
      width: pixel(CHECK_RESULT_COLUMN_WIDTH),
      renderCell: (row) => <CheckResultBadge result={row.result.outcome as CheckResult} />,
    },
    {
      key: "checked",
      header: "Checked",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (row) => <DateText value={row.result.checkedAt} withTime />,
    },
    {
      key: "records",
      header: "Records",
      width: pixel(96),
      renderCell: (row) => (
        <Button
          label="Records"
          aria-label={`Records for ${row.result.title} on ${row.domain}`}
          variant="ghost"
          onClick={() => onOpen(row.domain, row.result)}
        />
      ),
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
  busy,
  onEdit,
  onRemove,
  recentlySavedRowId,
  onRecentlySavedEnd,
}: {
  domains: readonly EmailDomain[];
  busy: boolean;
  onEdit: (domain: EmailDomain) => void;
  onRemove: (name: string) => void;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
}) {
  const menu = (domain: EmailDomain) => (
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
  );
  const narrowColumns: TableColumn<EmailDomain>[] = [{
    key: "name",
    header: "Domain",
    width: proportional(1),
    renderCell: (domain) => (
      <TightStack>
        <InlineRow justify="between" vAlign="start">
          <TightStack>
            <Text weight="semibold">{domain.name}</Text>
            <Text type="supporting" color="secondary">{domainSupporting(domain)}</Text>
          </TightStack>
          {menu(domain)}
        </InlineRow>
        <DomainState domain={domain} />
        <Text type="supporting" color="secondary">
          {domain.lastCheckedAt ? <>Checked <DateText value={domain.lastCheckedAt} withTime /></> : "Not checked yet"}
        </Text>
      </TightStack>
    ),
  }];
  const columns: TableColumn<EmailDomain>[] = [
    {
      key: "name",
      header: "Domain",
      width: proportional(2.2, { minWidth: 0 }),
      renderCell: (domain) => (
        <TightStack>
          <Text weight="semibold">{domain.name}</Text>
          <Text type="supporting" color="secondary">{domainSupporting(domain)}</Text>
        </TightStack>
      ),
    },
    {
      key: "state",
      header: "Latest state",
      width: proportional(1.2, { minWidth: 0 }),
      renderCell: (domain) => <DomainState domain={domain} />,
    },
    {
      key: "checked",
      header: "Checked",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (domain) => (
        domain.lastCheckedAt ? <DateText value={domain.lastCheckedAt} withTime /> : <Text color="secondary">Not checked yet</Text>
      ),
    },
    {
      key: "actions",
      header: "Actions",
      width: pixel(96),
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
      return;
    }
    toast.done("The run started. Results appear here when it ends.");
  }, [toast]);

  const disableSchedule = useCallback(async () => {
    const outcome = await vmRef.current.clearSchedule();
    if (isFailure(outcome)) {
      if (outcome.message) toast.failed("The schedule could not be turned off. Try again.", { retry: () => void disableSchedule() });
      return;
    }
    toast.clearFailures();
    toast.done("Schedule turned off.");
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
    toast.done(`${domain.name} is listed. Run now reads it.`);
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
    toast.done(`${domain.name} saved. ${runLabel} reads it with the updated settings.`);
  }

  async function saveInterval(hours: number) {
    const outcome = await vm.setInterval(hours);
    if (isFailure(outcome)) {
      if (outcome.message) setDrawerError(outcome.message);
      return;
    }
    setDrawer(undefined);
    toast.done(schedule ? "Schedule saved." : "Schedule enabled.");
  }

  async function remove(name: string) {
    const outcome = await vm.remove(name);
    if (isFailure(outcome)) {
      if (outcome.message) setRemoving({ name, error: outcome.message });
      return;
    }
    setRemoving(undefined);
    toast.done(`${name} is no longer listed.`);
  }

  if (vm.status === "unavailable") {
    return (
      <Page type="connection" mark={EMAIL_MARK} description={PAGE_DESCRIPTION} actions={null}>
        <EmptyState
          title="Email domains unavailable"
          headingLevel={2}
          description="Could not confirm operator access to this workspace."
          actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }
  if (!state && vm.status === "loading") return <WorkspacePending view="email-domains" />;
  if (!state) {
    return (
      <Page type="connection" mark={EMAIL_MARK} description={PAGE_DESCRIPTION} actions={null}>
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
        description={PAGE_DESCRIPTION}
        status={<ConnectorHealthText state="not_configured" />}
        primaryAction={(
          <Button
            id={ADD_DOMAIN_BUTTON_ID}
            label="Add domain"
            variant="primary"
            isDisabled={vm.busy}
            onClick={() => openDrawer("add")}
          />
        )}
        secondaryActions={<PageHeaderMenu label="Email domains actions" items={connectionHeaderLinks} />}
        overlays={drawers}
      >
        <Region title="Domains">
          <EmptyState
            isCompact
            title="No email domains yet"
            headingLevel={3}
            description={EMPTY_DOMAINS_DESCRIPTION}
          />
        </Region>
      </Page>
    );
  }

  const headerActions = (
    <>
      {!scheduleOn && (
        <Button label="Enable schedule" variant="secondary" isDisabled={vm.busy} onClick={() => openDrawer("schedule")} />
      )}
      <Button
        label={runLabel}
        variant="secondary"
        isLoading={running || vm.busy}
        isDisabled={running || vm.busy}
        onClick={() => void runNow()}
      />
      <PageHeaderMenu
        label="Email domains actions"
        items={[
          ...(scheduleOn ? [
            { label: "Edit schedule", isDisabled: vm.busy, onClick: () => openDrawer("schedule") },
            { label: "Disable schedule", isDisabled: vm.busy, onClick: () => void disableSchedule() },
            { type: "divider" as const },
          ] : []),
          ...connectionHeaderLinks,
        ]}
      />
    </>
  );

  const facts = (
    <Facts placement="page">
      <MetadataListItem label="Domains">
        {state.domains.length === 1 ? "1 domain" : `${state.domains.length} domains`}
      </MetadataListItem>
      <MetadataListItem label="Schedule">
        {schedule ? intervalText(schedule.intervalHours) : "Off"}
      </MetadataListItem>
      <MetadataListItem label="Latest run">
        {running ? <LifecycleText kind="connector_run" state="running" />
          : lastRun ? <DateText value={lastRun.finishedAt} withTime /> : "No run yet"}
      </MetadataListItem>
      <MetadataListItem label="Next run">
        {schedule ? <DateText value={schedule.nextRunAt} withTime /> : "Not scheduled"}
      </MetadataListItem>
      <MetadataListItem label="Resolver">{resolverLabel(state.resolver)}</MetadataListItem>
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
      description={PAGE_DESCRIPTION}
      status={<ConnectorHealthText state={emailDomainsHealth(state)} />}
      actions={headerActions}
      notice={(
        <PageNotice
          loadError={vm.status === "error"}
          actionError={error}
          running={running}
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
              ? "A run is in progress. Results appear here when it ends."
              : "Choose Run now to read each listed domain."}
          />
        ) : (
          <TestsTable
            rows={testRows}
            multipleDomains={state.domains.length > 1}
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
