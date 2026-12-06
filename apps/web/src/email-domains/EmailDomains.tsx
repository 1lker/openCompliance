import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ConnectionFacts } from "../connectors/ConnectionFacts";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { testHref } from "../test-catalog/display";
import { ActionRegion } from "../ui/ActionRegion";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { PageHeaderMenu, PageHeaderStatus } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import AddDomainDrawer from "./AddDomainDrawer";
import ResultDrawer from "./ResultDrawer";
import type { EmailDomain, EmailDomainResult, EmailDomains as EmailDomainsState } from "./transport";
import { dnssecText, emailDomainsHealth } from "./text";
import { isFailure, useEmailDomains } from "./useEmailDomains";

export const ADD_DOMAIN_BUTTON_ID = "add-email-domain";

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
    domain.sendsMail ? "Sends mail" : "Parked, never sends mail",
    domain.sendsMail ? `DKIM selectors: ${domain.selectors.length > 0 ? domain.selectors.join(", ") : "None set"}` : null,
    domain.dnssec ? `DNSSEC: ${dnssecText(domain.dnssec)}` : null,
  ];
  return parts.filter(Boolean).join(" · ");
}

function DomainState({ domain }: { domain: EmailDomain }) {
  const outcome = domainOutcome(domain.results);
  const summary = domainOutcomeSummary(domain.results);
  return (
    <VStack gap={0.5}>
      <CheckResultBadge result={outcome} />
      {summary && <Text type="supporting" color="secondary">{summary}</Text>}
    </VStack>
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
      <Banner
        status="error"
        role="alert"
        title={<Heading level={2}>The latest results could not be loaded.</Heading>}
        endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />}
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
  narrow,
  onOpen,
}: {
  rows: readonly TestRow[];
  multipleDomains: boolean;
  narrow: boolean;
  onOpen: (domain: string, result: EmailDomainResult) => void;
}) {
  const columns: TableColumn<TestRow>[] = narrow
    ? [{
      key: "test",
      header: "Test",
      width: proportional(1),
      renderCell: (row) => {
        const record = row.result.observations[0];
        return (
          <VStack gap={1}>
            <Link href={testHref(row.result.ruleId)} hasUnderline>{row.result.title}</Link>
            <Text type="supporting" color="secondary">
              {multipleDomains && <>{row.domain} · </>}
              <DateText value={row.result.checkedAt} withTime />
            </Text>
            {record && <Text type="supporting" color="secondary">{record.label}: {record.detail}</Text>}
            <HStack gap={2} vAlign="center" justify="between" wrap="wrap">
              <CheckResultBadge result={row.result.outcome as CheckResult} />
              <Button
                label="Records"
                aria-label={`Records for ${row.result.title} on ${row.domain}`}
                variant="ghost"
                size="sm"
                onClick={() => onOpen(row.domain, row.result)}
              />
            </HStack>
          </VStack>
        );
      },
    }]
    : [
      {
        key: "test",
        header: "Test",
        width: proportional(2, { minWidth: 0 }),
        renderCell: (row) => {
          const record = row.result.observations[0];
          return (
            <VStack gap={0.5}>
              <HStack gap={2} vAlign="center" wrap="wrap">
                <Link href={testHref(row.result.ruleId)} hasUnderline>{row.result.title}</Link>
                {multipleDomains && <Text type="supporting" color="secondary">{row.domain}</Text>}
              </HStack>
              {record && <Text type="supporting" color="secondary">{record.label}: {record.detail}</Text>}
            </VStack>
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
            size="sm"
            onClick={() => onOpen(row.domain, row.result)}
          />
        ),
      },
    ];
  return (
    <Table
      aria-label="Email domain tests"
      data={[...rows]}
      idKey="id"
      density="compact"
      dividers="rows"
      hasHover
      verticalAlign="middle"
      columns={columns}
    />
  );
}

function DomainsTable({
  domains,
  narrow,
  busy,
  onRemove,
}: {
  domains: readonly EmailDomain[];
  narrow: boolean;
  busy: boolean;
  onRemove: (name: string) => void;
}) {
  const menu = (domain: EmailDomain) => (
    <MoreMenu
      label={`Actions for ${domain.name}`}
      size="lg"
      alignment="end"
      isDisabled={busy}
      items={[{ label: "Remove domain", variant: "destructive" as const, onClick: () => onRemove(domain.name) }]}
    />
  );
  const columns: TableColumn<EmailDomain>[] = narrow
    ? [{
      key: "name",
      header: "Domain",
      width: proportional(1),
      renderCell: (domain) => (
        <VStack gap={1.5}>
          <HStack gap={2} justify="between" vAlign="start">
            <VStack gap={0.5}>
              <Text weight="semibold">{domain.name}</Text>
              <Text type="supporting" color="secondary">{domainSupporting(domain)}</Text>
            </VStack>
            {menu(domain)}
          </HStack>
          <DomainState domain={domain} />
          <Text type="supporting" color="secondary">
            {domain.lastCheckedAt ? <>Checked <DateText value={domain.lastCheckedAt} withTime /></> : "Not checked yet"}
          </Text>
        </VStack>
      ),
    }]
    : [
      {
        key: "name",
        header: "Domain",
        width: proportional(2.2, { minWidth: 0 }),
        renderCell: (domain) => (
          <VStack gap={0.5}>
            <Text weight="semibold">{domain.name}</Text>
            <Text type="supporting" color="secondary">{domainSupporting(domain)}</Text>
          </VStack>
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
        width: pixel(72),
        renderCell: menu,
      },
    ];
  return (
    <Table
      aria-label="Email domains"
      data={[...domains]}
      idKey="name"
      density="compact"
      dividers="rows"
      hasHover
      verticalAlign="middle"
      columns={columns}
    />
  );
}

export default function EmailDomains({ access, onAccessChange, onHeaderAction }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  onHeaderAction: (action: ReactNode) => void;
}) {
  const vm = useEmailDomains(access, onAccessChange);
  const vmRef = useRef(vm);
  vmRef.current = vm;
  const narrow = useIsNarrow();
  const toast = useActionToast();
  const [drawer, setDrawer] = useState<"add" | "schedule">();
  const [drawerError, setDrawerError] = useState("");
  const [error, setError] = useState("");
  const [removing, setRemoving] = useState<{ name: string; error: string }>();
  const [opened, setOpened] = useState<{ domain: string; result: EmailDomainResult }>();

  const state = vm.state;
  const schedule = state?.schedule ?? null;
  const hasDomains = (state?.domains.length ?? 0) > 0;
  const running = state?.running === true;
  const lastRun = state?.lastRun ?? null;
  const runLabel = lastRun ? "Run again" : "Run now";

  const openDrawer = useCallback((kind: "add" | "schedule") => {
    toast.clearFailures();
    setDrawerError("");
    setDrawer(kind);
  }, [toast]);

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

  const loaded = state !== undefined;
  const scheduleOn = schedule !== null;
  useEffect(() => {
    if (!loaded) {
      onHeaderAction(null);
      return;
    }
    const linksOut = [
      { label: "Open Setup check", href: views["setup-check"].href },
      { label: "Manage connectors", href: views.connectors.href },
    ];
    if (!hasDomains) {
      onHeaderAction(<PageHeaderMenu label="Email domains actions" items={linksOut} />);
      return;
    }
    onHeaderAction(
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
            ...linksOut,
          ]}
        />
      </>,
    );
  }, [loaded, hasDomains, scheduleOn, runLabel, running, vm.busy, openDrawer, runNow, disableSchedule, onHeaderAction]);
  useEffect(() => () => onHeaderAction(null), [onHeaderAction]);

  async function add(domain: { name: string; sendsMail: boolean; selectors: string[] }) {
    const outcome = await vm.add(domain);
    if (isFailure(outcome)) {
      if (outcome.message) setDrawerError(outcome.message);
      return;
    }
    setDrawer(undefined);
    toast.done(`${domain.name} is listed. Run now reads it.`);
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
      <EmptyState
        title="Email domains unavailable"
        headingLevel={2}
        description="Could not confirm operator access to this workspace."
        actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
      />
    );
  }
  if (!state && vm.status === "loading") return <WorkspacePending view="email-domains" />;
  if (!state) {
    return (
      <Banner
        status="error"
        role="alert"
        title={<Heading level={2}>Email domains could not be loaded.</Heading>}
        endContent={<Button label="Retry" variant="secondary" onClick={() => void vm.reload()} />}
      />
    );
  }

  const drawers = (
    <>
      <AddDomainDrawer
        isOpen={drawer === "add"}
        busy={vm.busy}
        error={drawerError}
        onSave={(domain) => void add(domain)}
        onClose={() => setDrawer(undefined)}
      />
      {drawer === "schedule" && (
        <ScheduleDialog
          enabled={schedule !== null}
          intervalHours={schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS}
          busy={vm.busy}
          error={drawerError}
          subtitle={SCHEDULE_SUBTITLE}
          onSave={(hours) => void saveInterval(hours)}
          onClose={() => setDrawer(undefined)}
        />
      )}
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
      <VStack gap={6}>
        <PageHeaderStatus><ConnectorHealthText state="not_configured" /></PageHeaderStatus>
        <ActionRegion title="Domains" actions={addDomainAction}>
          <EmptyState
            isCompact
            title="No email domains yet"
            headingLevel={3}
            description="Add the domains your organization sends mail from. Open Compliance reads their public DNS records and shows whether each publishes a valid SPF record, DKIM keys and an enforcing DMARC policy. No credentials are needed."
          />
        </ActionRegion>
        {drawers}
      </VStack>
    );
  }

  const testRows: TestRow[] = state.domains.flatMap((domain) =>
    domain.results.map((result) => ({ id: `${domain.name}:${result.ruleId}`, domain: domain.name, result })),
  );

  return (
    <VStack gap={6}>
      <PageHeaderStatus><ConnectorHealthText state={emailDomainsHealth(state)} /></PageHeaderStatus>
      <PageNotice
        loadError={vm.status === "error"}
        actionError={error}
        running={running}
        lastRun={lastRun}
        onRetry={() => void vm.reload()}
      />
      <Panel>
        <ConnectionFacts>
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
          <MetadataListItem label="Resolver">{state.resolver}</MetadataListItem>
        </ConnectionFacts>
      </Panel>

      <Region
        title="Tests"
        meta={running
          ? <LifecycleText kind="connector_run" state="running" />
          : lastRun ? <>Last run <DateText value={lastRun.finishedAt} withTime /></> : undefined}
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
            narrow={narrow}
            onOpen={(domain, result) => setOpened({ domain, result })}
          />
        )}
      </Region>

      <ActionRegion
        title="Domains"
        meta={state.domains.length === 1 ? "1 domain" : `${state.domains.length} domains`}
        actions={addDomainAction}
      >
        <DomainsTable
          domains={state.domains}
          narrow={narrow}
          busy={vm.busy}
          onRemove={(name) => setRemoving({ name, error: "" })}
        />
      </ActionRegion>

      {drawers}
      <ResultDrawer domain={opened?.domain} result={opened?.result} onClose={() => setOpened(undefined)} />
      {removing && (
        <AlertDialog
          isOpen
          onOpenChange={(open) => { if (!open && !vm.busy) setRemoving(undefined); }}
          title={`Remove ${removing.name}?`}
          description={[removing.error, "The domain is no longer checked. Results already recorded stay in the evidence."].filter(Boolean).join(" ")}
          actionLabel="Remove"
          isActionLoading={vm.busy}
          onAction={() => void remove(removing.name)}
        />
      )}
    </VStack>
  );
}
