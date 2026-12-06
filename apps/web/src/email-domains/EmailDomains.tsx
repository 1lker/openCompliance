import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { ActionRegion } from "../ui/ActionRegion";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Panel } from "../ui/Panel";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { WorkspacePending } from "../WorkspaceFeedback";
import AddDomainDrawer from "./AddDomainDrawer";
import EmailDomainsScheduleDialog from "./EmailDomainsScheduleDialog";
import ResultDrawer from "./ResultDrawer";
import type { EmailDomain, EmailDomainResult, EmailDomains as EmailDomainsState } from "./transport";
import { hoursText } from "./text";
import { isFailure, useEmailDomains } from "./useEmailDomains";

export const ADD_DOMAIN_BUTTON_ID = "add-email-domain";

function DomainResults({ domain, narrow, onOpen }: { domain: EmailDomain; narrow: boolean; onOpen: (result: EmailDomainResult) => void }) {
  if (domain.results.length === 0) {
    return (
      <EmptyState isCompact headingLevel={3} title="Not checked yet" description="Run now reads this domain." />
    );
  }
  return (
    <Panel as="ul" layout="rows" aria-label={`Results for ${domain.name}`}>
      {domain.results.map((result) => {
        const record = result.observations[0];
        const badge = <CheckResultBadge result={result.outcome as Parameters<typeof CheckResultBadge>[0]["result"]} />;
        return (
          <li key={result.ruleId}>
            <VStack gap={1}>
              {narrow ? (
                <>
                  <HStack>
                    <Button label={result.title} variant="ghost" onClick={() => onOpen(result)} />
                  </HStack>
                  <VStack gap={1} paddingInlineStart={3} hAlign="start">
                    {badge}
                    <Text type="supporting" color="secondary">{result.description}</Text>
                    {record && <Text type="supporting">{record.label}: {record.detail}</Text>}
                  </VStack>
                </>
              ) : (
                <>
                  <HStack gap={2} vAlign="center" justify="between" wrap="wrap">
                    <Button label={result.title} variant="ghost" onClick={() => onOpen(result)} />
                    {badge}
                  </HStack>
                  <VStack gap={1} paddingInlineStart={3}>
                    <Text type="supporting" color="secondary">{result.description}</Text>
                    {record && <Text type="supporting">{record.label}: {record.detail}</Text>}
                  </VStack>
                </>
              )}
            </VStack>
          </li>
        );
      })}
    </Panel>
  );
}

function dnssecValue(status: string): string {
  switch (status) {
    case "validated": return "Validated";
    case "not_signed": return "Not signed";
    default: return "Not determinable";
  }
}

function DomainFacts({ domain, narrow }: { domain: EmailDomain; narrow: boolean }) {
  return (
    <MetadataList orientation={narrow ? "vertical" : "horizontal"}>
      <MetadataListItem label="Mail">{domain.sendsMail ? "Sends mail" : "Parked, never sends mail"}</MetadataListItem>
      {domain.sendsMail && (
        <MetadataListItem label="DKIM selectors">
          {domain.selectors.length > 0 ? domain.selectors.join(", ") : "None set"}
        </MetadataListItem>
      )}
      {domain.dnssec && (
        <MetadataListItem label="DNSSEC">{dnssecValue(domain.dnssec)}</MetadataListItem>
      )}
      {domain.lastCheckedAt && (
        <MetadataListItem label="Checked"><DateText value={domain.lastCheckedAt} withTime /></MetadataListItem>
      )}
    </MetadataList>
  );
}

/** The schedule's three facts (DESIGN.md pattern 18): its interval, the latest run and the next. */
function ScheduleFacts({ state }: { state: EmailDomainsState }) {
  const { schedule, lastRun, running } = state;
  return (
    <MetadataList orientation="horizontal">
      <MetadataListItem label="Schedule">{schedule ? `Every ${hoursText(schedule.intervalHours)}` : "Off"}</MetadataListItem>
      <MetadataListItem label="Latest run">{lastRun ? <DateText value={lastRun.finishedAt} withTime /> : "None yet"}</MetadataListItem>
      {(!schedule || !running) && (
        <MetadataListItem label="Next run">
          {schedule ? <DateText value={schedule.nextRunAt} withTime /> : "Not scheduled"}
        </MetadataListItem>
      )}
    </MetadataList>
  );
}

export default function EmailDomains({ access, onAccessChange, onHeaderAction }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  onHeaderAction: (action: ReactNode) => void;
}) {
  const vm = useEmailDomains(access, onAccessChange);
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

  function openDrawer(kind: "add" | "schedule") {
    toast.clearFailures();
    setDrawerError("");
    setDrawer(kind);
  }

  const loaded = state !== undefined;
  useEffect(() => {
    const add = <Button id={ADD_DOMAIN_BUTTON_ID} label="Add domain" variant="primary" onClick={() => openDrawer("add")} />;
    onHeaderAction(!loaded ? null : hasDomains ? (
      <>
        {add}
        <Button label="Run now" variant="secondary" isLoading={running || vm.busy} isDisabled={running || vm.busy}
          onClick={() => void runNow()} />
      </>
    ) : add);
  }, [loaded, hasDomains, running, vm.busy]);
  useEffect(() => () => onHeaderAction(null), [onHeaderAction]);

  async function runNow() {
    setError("");
    const outcome = await vm.run();
    if (isFailure(outcome)) {
      if (outcome.message) setError(outcome.message);
      return;
    }
    toast.done("The run started. Results appear here when it ends.");
  }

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

  async function disableSchedule() {
    const outcome = await vm.clearSchedule();
    if (isFailure(outcome)) {
      if (outcome.message) toast.failed("The schedule could not be turned off. Try again.", { retry: () => void disableSchedule() });
      return;
    }
    toast.clearFailures();
    toast.done("Schedule turned off.");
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
    return <EmptyState title="Email domains unavailable" headingLevel={2}
      description="Could not confirm operator access to this workspace."
      actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />;
  }
  if (!state && vm.status === "loading") return <WorkspacePending view="email-domains" />;
  if (!state) {
    return <Banner status="error" role="alert" title={<Heading level={2}>Email domains could not be loaded.</Heading>}
      endContent={<Button label="Retry" variant="secondary" onClick={() => void vm.reload()} />} />;
  }

  const lastRun = state.lastRun;
  const drawers = (
    <>
      <AddDomainDrawer isOpen={drawer === "add"} busy={vm.busy} error={drawerError}
        onSave={(domain) => void add(domain)} onClose={() => setDrawer(undefined)} />
      {drawer === "schedule" && (
        <EmailDomainsScheduleDialog enabled={schedule !== null}
          intervalHours={schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS} busy={vm.busy} error={drawerError}
          onSave={(hours) => void saveInterval(hours)} onClose={() => setDrawer(undefined)} />
      )}
    </>
  );

  if (!hasDomains) {
    return (
      <>
        <EmptyState title="No email domains yet" headingLevel={2}
          description="Add the domains your organization sends mail from. Open Compliance reads their public DNS records and shows whether each publishes a valid SPF record, DKIM keys and an enforcing DMARC policy. No credentials are needed." />
        {drawers}
      </>
    );
  }

  return (
    <VStack gap={5}>
      {vm.status === "error" && (
        <Banner status="error" role="alert" title={<Heading level={2}>The latest results could not be loaded.</Heading>}
          endContent={<Button label="Retry" variant="secondary" onClick={() => void vm.reload()} />} />
      )}
      {error && <Banner status="error" role="alert" title={error} />}
      {running && <Banner status="info" role="status" title="A run is in progress. Results update here when it ends." />}
      {!running && lastRun && !lastRun.complete && (
        <Banner status="warning" role="status" title="Some lookups of the last run failed or timed out."
          description="A result that rests on a failed lookup reads as insufficient evidence, never as a pass. Run again to retry." />
      )}
      <ActionRegion title="Schedule"
        menu={schedule ? (
          <MoreMenu label="Schedule actions" alignment="end" items={[
            { label: "Edit schedule", isDisabled: vm.busy, onClick: () => openDrawer("schedule") },
            { label: "Disable schedule", isDisabled: vm.busy, onClick: () => void disableSchedule() },
          ]} />
        ) : undefined}
        actions={schedule ? undefined : <Button label="Enable schedule" variant="secondary" onClick={() => openDrawer("schedule")} />}
        description={`Records are read through ${state.resolver}, with the DNSSEC status of each domain where it can be determined.`}>
        <Panel><ScheduleFacts state={state} /></Panel>
      </ActionRegion>
      {state.domains.map((domain) => (
        <ActionRegion key={domain.name} title={domain.name}
          menu={(
            <MoreMenu label={`Actions for ${domain.name}`} alignment="end"
              items={[{ label: "Remove domain", variant: "destructive" as const, onClick: () => setRemoving({ name: domain.name, error: "" }) }]} />
          )}>
          <VStack gap={3}>
            <DomainFacts domain={domain} narrow={narrow} />
            <DomainResults domain={domain} narrow={narrow} onOpen={(result) => setOpened({ domain: domain.name, result })} />
          </VStack>
        </ActionRegion>
      ))}
      {drawers}
      <ResultDrawer domain={opened?.domain} result={opened?.result} onClose={() => setOpened(undefined)} />
      {removing && (
        <AlertDialog isOpen onOpenChange={(open) => { if (!open && !vm.busy) setRemoving(undefined); }}
          title={`Remove ${removing.name}?`}
          description={[removing.error, "The domain is no longer checked. Results already recorded stay in the evidence."].filter(Boolean).join(" ")}
          actionLabel="Remove" isActionLoading={vm.busy} onAction={() => void remove(removing.name)} />
      )}
    </VStack>
  );
}
