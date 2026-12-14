import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Heading } from "@astryxdesign/core/Heading";
import { Icon } from "@astryxdesign/core/Icon";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { Theme } from "@astryxdesign/core/theme";
import { VStack } from "@astryxdesign/core/VStack";
import { useState, type ReactNode } from "react";
import { useAppearance } from "../../appearance";
import "../ui.css";
import { DateField } from "../DateField";
import { DateText } from "../DateText";
import type { WorkspaceAccess } from "../../api";
import { Identifier } from "../Identifier";
import { NotSetUp } from "../NotSetUp";
import { PageHeader } from "../PageHeader";
import { Person, type PersonRecord } from "../Person";
import { Region } from "../Region";
import { EmptyState } from "../states/EmptyState";
import { FullPageState } from "../states/FullPageState";
import { useActionToast } from "../feedback";
import { Notice } from "../states/Notice";
import { PageFailure } from "../states/PageFailure";
import { Pager } from "../states/Pager";
import { PageSkeleton } from "../states/PageSkeleton";
import { CHECK_RESULT_FORMS, CheckResultBadge, type CheckResult } from "../status/CheckResultBadge";
import { CONNECTOR_HEALTH_FORMS, ConnectorHealthText, type ConnectionHealthState } from "../status/ConnectorHealthText";
import { COVERAGE_FORMS, CoverageText, type Coverage } from "../status/CoverageText";
import { DISPOSITION_FORMS, DispositionText, type Disposition } from "../status/DispositionText";
import { SETUP_STAGE_FORMS, SetupStageText, type SetupStageState } from "../status/SetupStageText";
import { DueText, type TimeState } from "../status/DueText";
import { LIFECYCLES, LifecycleText, type LifecycleKind, type LifecycleState } from "../status/LifecycleText";
import { OC_ICON_NAMES } from "../icons";
import "./gallery.css";

const priya: PersonRecord = { id: "mem_4k2p9", displayName: "Priya Shah", active: true };
const daniel: PersonRecord = { id: "mem_8d1x3", displayName: "Daniel Okafor", active: true };
const former: PersonRecord = { id: "mem_2m7q5", displayName: "Maria Gonzalez", active: false };
const unnamed: PersonRecord = { id: "mem_9s4c1", displayName: "", active: true };
const longName: PersonRecord = {
  id: "mem_7z3n6",
  displayName: "Alexandra Konstantinopoulou-Featherstonehaugh",
  active: true,
};

const operatorAccess: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const reviewerAccess: WorkspaceAccess = { workspaceId: "northwind", memberId: "daniel-okafor", role: "reviewer" };
const revisionFingerprint = "sha256:4be1a07f6d9c2e51b83a0f4c7d29e6b1a5c38d70f4e92b6a1c05d83e7f2ac09a";
const asOf = "2026-12-03T09:00:00Z";
/** A state a newer server could send that this client's families do not list. */
const unknownValue = "awaiting_countersignature";

const checkResults = Object.keys(CHECK_RESULT_FORMS) as CheckResult[];
const healthStates = Object.keys(CONNECTOR_HEALTH_FORMS) as ConnectionHealthState[];
const coverages = Object.keys(COVERAGE_FORMS) as Coverage[];
const dispositions = Object.keys(DISPOSITION_FORMS) as Disposition[];
const setupStages = Object.keys(SETUP_STAGE_FORMS) as SetupStageState[];
const lifecycleKinds = Object.keys(LIFECYCLES) as LifecycleKind[];
const timeStates: { state: TimeState; date: string | null; prefix?: string }[] = [
  { state: "overdue", date: "2026-11-28" },
  { state: "due_soon", date: "2026-12-22" },
  { state: "expired", date: "2027-01-14" },
  { state: "stale", date: "2026-11-02T06:00:00Z" },
  { state: "period_ended", date: "2026-12-31" },
  { state: "none", date: "2027-01-14", prefix: "Expires" },
  { state: "none", date: null },
  { state: "waiting", date: "2026-11-30" },
  { state: "in_period", date: "2026-06-30", prefix: "Merged" },
  { state: "outside_period", date: "2025-12-01", prefix: "Merged" },
  { state: "expiring", date: "2027-01-14" },
  { state: "due_today", date: "2026-12-03" },
];

function Specimen({ id, label, children }: { id: string; label: string; children: ReactNode }) {
  return (
    <div className="gallery-specimen" data-testid={id}>
      <Text type="supporting" color="secondary">{label}</Text>
      <div className="gallery-specimen-body">{children}</div>
    </div>
  );
}

function Group({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return (
    <section aria-labelledby={id} className="gallery-group">
      <Heading level={2} id={id}>{title}</Heading>
      <VStack gap={2}>{children}</VStack>
    </section>
  );
}

/** PREVIEW (shadcn catalog 07): every toast form, raised for real through `useActionToast`. */
function ToastSpecimens() {
  const toast = useActionToast();
  const wait = (ms: number, fail = false) => new Promise<void>((resolve, reject) => {
    window.setTimeout(() => (fail ? reject(new Error("preview")) : resolve()), ms);
  });
  return (
    <Specimen id="toasts" label="Done, failed and progress toasts">
      <div className="gallery-toast-buttons">
        <Button label="Done" variant="secondary" onClick={() => toast.done("Control saved")} />
        <Button label="Done with Undo" variant="secondary" onClick={() => toast.done("Owner changed", { undo: () => undefined })} />
        <Button label="Failed" variant="secondary" onClick={() => toast.failed("Could not archive the policy", { retry: () => undefined })} />
        <Button
          label="Progress, then done"
          variant="secondary"
          onClick={() => void toast.progress("Exporting evidence…", wait(2000), { done: "Evidence exported", failed: "Could not export evidence" })}
        />
        <Button
          label="Progress, then failed"
          variant="secondary"
          onClick={() => void toast.progress("Sending reminders…", wait(2000, true), { done: "Reminders sent", failed: "Could not send reminders", retry: () => undefined }).catch(() => undefined)}
        />
      </div>
    </Specimen>
  );
}

export default function Gallery() {
  const { appearance, theme } = useAppearance();
  const [date, setDate] = useState<DateInputProps["value"]>("2026-12-03");
  const [refreshRetries, setRefreshRetries] = useState(0);
  const [loadRetries, setLoadRetries] = useState(0);
  const [pagerPage, setPagerPage] = useState(2);
  return (
    <Theme theme={theme} mode={appearance.mode}>
      <main className="gallery">
        <PageHeader
          title="Shared display components"
          description="People, identifiers, dates and statuses as every screen shows them."
          primaryAction={<Button label="New control" variant="primary" />}
          secondaryActions={
            <>
              <Button label="Export" variant="secondary" />
              <MoreMenu label="More actions" alignment="end" items={[{ label: "Retire control", onClick: () => undefined }]} />
            </>
          }
        />

        <Group id="gallery-people" title="People">
          <Specimen id="person-owner" label="Owner"><Person person={priya} secondary="Security lead" /></Specimen>
          <Specimen id="person-with-id" label="With ID"><Person person={daniel} showId /></Specimen>
          <Specimen id="person-inactive" label="Left the workspace"><Person person={former} /></Specimen>
          <Specimen id="person-unnamed" label="No name recorded"><Person person={unnamed} /></Specimen>
          <Specimen id="person-no-owner" label="No owner"><Person person={null} /></Specimen>
          <Specimen id="person-no-reviewer" label="No reviewer"><Person person={null} emptyLabel="No reviewer" /></Specimen>
          <Specimen id="person-long-name" label="Long name"><Person person={longName} /></Specimen>
        </Group>

        <Group id="gallery-identifiers" title="Identifiers">
          <Specimen id="identifier-fingerprint" label="Revision fingerprint"><Identifier value={revisionFingerprint} label="revision fingerprint" /></Specimen>
          <Specimen id="identifier-short" label="Short value stays whole"><Identifier value="CC8.1" label="requirement code" /></Specimen>
        </Group>

        <Group id="gallery-dates" title="Dates">
          <Specimen id="date" label="Date"><DateText value="2026-12-03T09:00:00Z" /></Specimen>
          <Specimen id="date-time" label="Date and time"><DateText value="2026-12-03T09:00:00.123456Z" withTime /></Specimen>
          <Specimen id="date-day-end" label="Day end in UTC"><DateText value="2026-12-03T23:59:00Z" withTime /></Specimen>
          <Specimen id="date-field" label="Date field">
            <DateField label="Review date" value={date} onChange={setDate} />
          </Specimen>
        </Group>

        <Group id="gallery-results" title="Check results">
          {checkResults.map((result) => (
            <Specimen key={result} id={`result-${result}`} label={result}><CheckResultBadge result={result} /></Specimen>
          ))}
        </Group>

        <Group id="gallery-health" title="Connection health">
          {healthStates.map((state) => (
            <Specimen key={state} id={`health-${state}`} label={state}><ConnectorHealthText state={state} /></Specimen>
          ))}
        </Group>

        <Group id="gallery-not-set-up" title="Not set up">
          <Specimen id="not-set-up-operator" label="Operator">
            <NotSetUp
              capability="Document storage"
              consequence="Files cannot be uploaded or downloaded until private storage is set up."
              access={operatorAccess}
              headingLevel={3}
            />
          </Specimen>
          <Specimen id="not-set-up-member" label="Any other role">
            <NotSetUp
              capability="Follow-up drafting"
              consequence="Follow-up requests cannot be drafted for you. Write them yourself until it is set up."
              access={reviewerAccess}
            />
          </Specimen>
          <Specimen id="not-set-up-labelled-by" label="Labelled by page heading">
            <VStack gap={2}>
              <Heading level={3} id="gallery-not-set-up-heading">Rippling</Heading>
              <NotSetUp
                labelledBy="gallery-not-set-up-heading"
                consequence="The people roster and tests cannot run until Rippling is set up."
                access={operatorAccess}
              />
            </VStack>
          </Specimen>
          <Specimen id="not-set-up-not-in-setup-check" label="Operator, not in Setup check">
            <NotSetUp
              capability="Audit handoff signing"
              consequence="No package can be exported until signing is set up."
              access={operatorAccess}
              inSetupCheck={false}
            />
          </Specimen>
        </Group>

        <Group id="gallery-regions" title="Regions">
          <Specimen id="region-meta-and-actions" label="Meta beside title, trailing actions">
            <Region
              title="Connected repositories"
              level={3}
              meta="12 repositories"
              description="Repositories included in scheduled compliance checks."
              actions={<Button label="Sync now" variant="secondary" />}
            >
              <Text color="secondary">Region body content sits below the heading row.</Text>
            </Region>
          </Specimen>
          <Specimen id="region-meta-and-menu" label="Meta beside title, menu pinned right">
            <Region
              title="Signing keys"
              level={3}
              meta="2 keys"
              menu={<MoreMenu label="Signing key actions" alignment="end" items={[{ label: "Rotate key", onClick: () => undefined }]} />}
            >
              <Text color="secondary">Menu stays pinned at the end while meta stays beside the title.</Text>
            </Region>
          </Specimen>
        </Group>

        <Group id="gallery-page-failures" title="Page failures">
          <Specimen id="page-failure-denied" label="Denied">
            <PageFailure
              kind="denied"
              title="Audit engagements unavailable"
              grantedBy="an operator of this workspace"
              headingLevel={3}
            />
          </Specimen>
          <Specimen id="page-failure-refresh" label="Refresh failed">
            <VStack gap={2}>
              <PageFailure
                kind="refresh"
                title="Could not refresh controls"
                loadedAt={asOf}
                onRetry={() => setRefreshRetries((count) => count + 1)}
              />
              <Text type="supporting" color="secondary">Refresh retry count: {refreshRetries}</Text>
            </VStack>
          </Specimen>
          <Specimen id="page-failure-refresh-invalid-loaded-at" label="Refresh failed (unset timestamp)">
            <PageFailure
              kind="refresh"
              title="Could not refresh controls"
              description="The latest data could not be loaded."
              loadedAt={0}
              onRetry={() => undefined}
            />
          </Specimen>
          <Specimen id="page-failure-refresh-epoch-string" label="Refresh failed (epoch string timestamp)">
            <PageFailure
              kind="refresh"
              title="Could not refresh controls"
              description="The latest data could not be loaded."
              loadedAt="1970-01-01T00:00:00.000Z"
              onRetry={() => undefined}
            />
          </Specimen>
          <Specimen id="page-failure-load" label="Load failed">
            <VStack gap={2}>
              <PageFailure
                kind="load"
                title="Could not load controls"
                description="The control register could not be read. Try again."
                headingLevel={3}
                onRetry={() => setLoadRetries((count) => count + 1)}
              />
              <Text type="supporting" color="secondary">Load retry count: {loadRetries}</Text>
            </VStack>
          </Specimen>
        </Group>

        <Group id="gallery-empty-states" title="Empty states">
          <Specimen id="empty-first-use" label="First use">
            <EmptyState variant="first-use">Imports and their reports appear here.</EmptyState>
          </Specimen>
          <Specimen id="empty-first-use-hint" label="First use, two lines">
            <EmptyState variant="first-use" hint="Each one keeps its report.">Imports appear here.</EmptyState>
          </Specimen>
          <Specimen id="empty-no-results" label="No results">
            <EmptyState variant="no-results" />
          </Specimen>
          <Specimen id="empty-no-results-action" label="No results, with its one action">
            <EmptyState variant="no-results" action={<Button label="Clear filters" variant="ghost" />}>No vendors match.</EmptyState>
          </Specimen>
          <Specimen id="empty-no-permission" label="No permission">
            <EmptyState variant="no-permission" grantedBy="an operator of this workspace" />
          </Specimen>
          <Specimen id="empty-region" label="Inside a region">
            <EmptyState variant="first-use" placement="region">No evidence yet.</EmptyState>
          </Specimen>
        </Group>

        <Group id="gallery-notices" title="Notices">
          <Specimen id="notice-info" label="Info">
            <Notice status="info" title="This control was retired on 3 Dec 2026." description="Its history stays." />
          </Specimen>
          <Specimen id="notice-warning" label="Warning, with its one action">
            <Notice
              status="warning"
              title="Expected AWS account is not set."
              description="Set a 12-digit account before importing a scan."
              action={<Button label="Open settings" variant="secondary" />}
            />
          </Specimen>
          <Specimen id="notice-error" label="Error, with Retry">
            <Notice status="error" title="Could not save the change." action={<Button label="Retry" variant="secondary" />} />
          </Specimen>
        </Group>

        <Group id="gallery-pager" title="Pager">
          <Specimen id="pager-total" label="With a total">
            <Pager
              label="Gallery pages"
              page={pagerPage}
              pageSize={25}
              totalItems={143}
              onChange={setPagerPage}
            />
          </Specimen>
          <Specimen id="pager-first" label="First page (previous disabled)">
            <Pager label="First page" page={1} pageSize={30} itemCount={30} hasMore onChange={() => undefined} />
          </Specimen>
          <Specimen id="pager-last" label="Last page (next disabled)">
            <Pager label="Last page" page={6} pageSize={25} totalItems={143} onChange={() => undefined} />
          </Specimen>
          <Specimen id="pager-one-page" label="One page: nothing drawn">
            <Pager label="One page" page={1} pageSize={25} totalItems={12} onChange={() => undefined} />
          </Specimen>
        </Group>

        <Group id="gallery-full-page-states" title="Full-page states (preview)">
          <Specimen id="full-page-not-found" label="Not found">
            <FullPageState kind="not-found" headingLevel={2} home={{ href: "#", label: "Go to Home" }} />
          </Specimen>
          <Specimen id="full-page-load-failed" label="Load failed">
            <FullPageState kind="load-failed" headingLevel={2} onRetry={() => undefined} reference="c33189eb-4492-4647-a41b-552f1316dbee" />
          </Specimen>
          <Specimen id="full-page-no-access" label="No access">
            <FullPageState kind="no-access" headingLevel={2} home={{ href: "#", label: "Go to My work" }} />
          </Specimen>
        </Group>

        <Group id="gallery-toasts" title="Toasts (preview)">
          <ToastSpecimens />
        </Group>

        <Group id="gallery-page-skeletons" title="Page skeletons">
          <Specimen id="page-skeleton-form" label="Form page">
            <PageSkeleton kind="form" label="Loading form" hideHeader />
          </Specimen>
        </Group>

        <Group id="gallery-coverage" title="Source coverage">
          {coverages.map((coverage) => (
            <Specimen key={coverage} id={`coverage-${coverage}`} label={coverage}><CoverageText coverage={coverage} /></Specimen>
          ))}
        </Group>

        <Group id="gallery-disposition" title="Reviewer disposition">
          {dispositions.map((disposition) => (
            <Specimen key={disposition} id={`disposition-${disposition}`} label={disposition}>
              <DispositionText disposition={disposition} reviewer={daniel.displayName} />
            </Specimen>
          ))}
        </Group>

        <Group id="gallery-setup-stage" title="Setup stage">
          {setupStages.map((state) => (
            <Specimen key={state} id={`setup-stage-${state}`} label={state}><SetupStageText state={state} /></Specimen>
          ))}
        </Group>

        <Group id="gallery-lifecycle" title="Lifecycle">
          {lifecycleKinds.flatMap((kind) => (Object.keys(LIFECYCLES[kind]) as LifecycleState<typeof kind>[]).map((state) => (
            <Specimen key={`${kind}-${state}`} id={`lifecycle-${kind}-${state}`} label={`${kind}: ${state}`}>
              <LifecycleText kind={kind} state={state} />
            </Specimen>
          )))}
        </Group>

        <Group id="gallery-time" title="Governing dates">
          {timeStates.map(({ state, date: due, prefix }, index) => (
            <Specimen key={index} id={`time-${index}`} label={due ? state : "no date"}>
              <DueText date={due} state={state} prefix={prefix} />
            </Specimen>
          ))}
          <Specimen id="time-lateness" label="overdue, with lateness"><DueText date="2026-11-28" state="overdue" asOf={asOf} /></Specimen>
        </Group>

        <Group id="gallery-unknown" title="A value this client does not know">
          <Specimen id="unknown-result" label="check result"><CheckResultBadge result={unknownValue as CheckResult} /></Specimen>
          <Specimen id="unknown-health" label="connection health">
            <ConnectorHealthText state={unknownValue as ConnectionHealthState} />
          </Specimen>
          <Specimen id="unknown-coverage" label="coverage"><CoverageText coverage={unknownValue as Coverage} /></Specimen>
          <Specimen id="unknown-disposition" label="disposition">
            <DispositionText disposition={unknownValue as Disposition} />
          </Specimen>
          <Specimen id="unknown-setup-stage" label="setup stage">
            <SetupStageText state={unknownValue as SetupStageState} />
          </Specimen>
          <Specimen id="unknown-lifecycle" label="lifecycle">
            <LifecycleText kind="record" state={unknownValue as LifecycleState<"record">} />
          </Specimen>
          <Specimen id="unknown-time" label="time state"><DueText date="2026-12-03" state={unknownValue as TimeState} /></Specimen>
        </Group>

        <Group id="gallery-icons" title="Icons">
          <div className="gallery-icons">
            {OC_ICON_NAMES.map((name) => (
              <span key={name} className="gallery-icon" data-icon={name}>
                <Icon icon={name} size="md" />
                <Text type="supporting" color="secondary">{name}</Text>
              </span>
            ))}
          </div>
        </Group>
      </main>
    </Theme>
  );
}
