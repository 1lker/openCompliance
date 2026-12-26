import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useCallback, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { setupGuide } from "../connector-coverage/display";
import type { ConnectorActions } from "../connector-screen/ConnectorActions";
import ConnectorScreen from "../connector-screen/ConnectorScreen";
import { ConnectorTestsRegion } from "../connectors/ConnectorTestsRegion";
import type { ConnectorTestRow } from "../connectors/connectorTestRow";
import { connectorText } from "../connectors/connectorText";
import { CountedResult, useCountedRow, worstResult } from "../connectors/countedRows";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { testTitle } from "../i18n/testTitles";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatCount } from "../ui/format";
import { SetupGuideLinks } from "../ui/GuideLinks";
import {
  EmptyState,
  Facts,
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
import AddWebsiteDrawer from "./AddWebsiteDrawer";
import ResultDrawer from "./ResultDrawer";
import type { Website, WebsiteResult } from "./transport";
import { isFailure, useWebsites } from "./useWebsites";
import { websiteResultRow } from "./websiteResultRow";

const ADD_WEBSITE_BUTTON_ID = "add-website";

/** What the approval example writes before a rule's own statement, and as the source of what was read. */
const EXAMPLE_PREFIX = "Example run on synthetic data. ";
const EXAMPLE_SOURCE = "Example data";

function outcomeSummary(rows: readonly ConnectorTestRow[]): string {
  const count = (result: CheckResult) => rows.filter((row) => row.result === result).length;
  const [passed, failed, insufficient] = [count("passed"), count("failed"), count("insufficient_evidence")];
  if (failed === 0 && insufficient === 0) return connectorText("providers.emailDomains.ofPassed", { v0: passed, v1: rows.length });
  return [
    failed > 0 ? connectorText("providers.common.failed2", { v0: failed }) : undefined,
    insufficient > 0 ? connectorText("providers.common.insufficient", { v0: insufficient }) : undefined,
    passed > 0 ? connectorText("providers.common.passed2", { v0: passed }) : undefined,
  ].filter(Boolean).join(", ");
}

/** A website's most pressing result, by the results the rows above still count. */
function WebsiteState({ website }: { website: Website }) {
  const { t } = useTranslation("evidence-connectors");
  const judge = useCountedRow();
  if (website.results.length === 0) {
    return website.lastCheckedAt
      ? <CheckResultBadge result="not_run" />
      : <Text type="supporting" color="secondary">{t("providers.common.notCheckedYet2")}</Text>;
  }
  const rows = website.results.map((item) => judge(websiteResultRow(website.name, item)));
  const needed = rows.filter((row) => !row.isUncounted);
  const shown = needed.length > 0 ? needed : rows;
  const result = worstResult(shown.map((row) => row.result)) ?? "not_run";
  // While nobody can say what counts, a failure stays named and the rest is withheld.
  const isKept = result === "failed" || result === "insufficient_evidence";
  const withheld = isKept ? undefined : shown.find((row) => row.status !== undefined);
  const lead = withheld ?? shown.find((row) => row.result === result);
  return (
    <TightStack>
      {lead ? <CountedResult row={lead} /> : <CheckResultBadge result="not_run" />}
      {!withheld && <Text type="supporting" color="secondary">{outcomeSummary(shown)}</Text>}
    </TightStack>
  );
}

/** The one notice the page shows (DESIGN.md pattern 18), most pressing first. */
function PageNotice({ loadError, actionError, isExample, onRetry }: {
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
  if (actionError) return <Banner status="error" role="alert" title={actionError} />;
  return isExample ? <Text as="p" color="secondary">{t("providers.emailDomains.exampleRun")}</Text> : null;
}

/** Each website's tests; a row opens what the website answered. */
function websiteTestRows(websites: readonly Website[], onOpen: (website: string, result: WebsiteResult) => void): ConnectorTestRow[] {
  return websites.flatMap((website) => website.results.map((result) => {
    // The example's summary is the rule itself and finds nothing.
    const finding = result.outcome === "failed" && !result.description.endsWith(result.statement) ? result.description : undefined;
    return {
      ...websiteResultRow(website.name, result),
      id: `${website.name}:${result.ruleId}`,
      // A finding names its website itself.
      facts: websites.length > 1 && !finding?.includes(website.name) ? [website.name] : [],
      coverage: result.coverage === "partial" ? "partial" as const : null,
      openRecords: () => onOpen(website.name, result),
      finding,
      menu: (
        <MoreMenu
          label={connectorText("providers.emailDomains.actionsForOn", { v0: testTitle(result.title), v1: website.name })}
          alignment="end"
          items={[
            { label: connectorText("providers.websites.viewAnswers"), onClick: () => onOpen(website.name, result) },
            { label: connectorText("providers.emailDomains.openTestInCatalog"), href: testHref(result.ruleId) },
          ]}
        />
      ),
    };
  }));
}

function WebsitesTable({ websites, busy, onRemove, recentlySavedRowId, onRecentlySavedEnd }: {
  websites: readonly Website[];
  busy: boolean;
  onRemove: (name: string) => void;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const name = (website: Website) => <Text weight="semibold">{website.name}</Text>;
  const menu = (website: Website) => (
    <RowHoverActions>
      <MoreMenu
        label={t("providers.common.actionsFor", { v0: website.name })}
        alignment="end"
        isDisabled={busy}
        items={[{
          label: t("providers.websites.removeWebsite"),
          variant: "destructive" as const,
          onClick: () => onRemove(website.name),
        }]}
      />
    </RowHoverActions>
  );
  const narrowColumns: TableColumn<Website>[] = [{
    key: "name",
    header: t("providers.websites.website"),
    width: proportional(1),
    renderCell: (website) => (
      <TightStack>
        <InlineRow justify="between" vAlign="start" wrap="nowrap" fill="start">
          {name(website)}
          {menu(website)}
        </InlineRow>
        <WebsiteState website={website} />
      </TightStack>
    ),
  }];
  const columns: TableColumn<Website>[] = [
    {
      key: "name",
      header: t("providers.websites.website"),
      width: proportional(3, { minWidth: 0 }),
      renderCell: (website) => <ItemLines lead={name(website)} />,
    },
    {
      key: "state",
      header: t("providers.emailDomains.latestState"),
      width: proportional(1, { minWidth: CHECK_RESULT_COLUMN_WIDTH }),
      renderCell: (website) => <WebsiteState website={website} />,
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
      aria-label={t("connectors.websites")}
      data={websites}
      idKey="name"
      columns={columns}
      narrowColumns={narrowColumns}
      recentlySavedRowId={recentlySavedRowId}
      onRecentlySavedEnd={onRecentlySavedEnd}
    />
  );
}

/** The workspace's own websites: what their HTTPS tests found, the schedule, and the list itself. */
export default function Websites({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation("evidence-connectors");
  const vm = useWebsites(access);
  const vmRef = useRef(vm);
  vmRef.current = vm;
  const toast = useActionToast();
  const [drawer, setDrawer] = useState<"add" | "schedule">();
  const [drawerError, setDrawerError] = useState("");
  const [error, setError] = useState("");
  const [removing, setRemoving] = useState<{ name: string; error: string }>();
  const [opened, setOpened] = useState<{ website: string; result: WebsiteResult }>();
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(access.workspaceId);

  const openDrawer = useCallback((kind: "add" | "schedule") => {
    toast.clearFailures();
    setDrawerError("");
    setDrawer(kind);
  }, [toast]);

  const disableSchedule = useCallback(async () => {
    const outcome = await vmRef.current.clearSchedule();
    if (isFailure(outcome)) {
      if (outcome.message) toast.failed(t("providers.common.theScheduleCouldNotBeTurnedOffTry"), { retry: () => void disableSchedule() });
      return;
    }
    toast.clearFailures();
    toast.done(t("providers.common.scheduleTurnedOff"));
  }, [t, toast]);

  const state = vm.state;
  if (vm.status === "unavailable") return <ConnectorScreen provider="websites" denied="scope" />;
  if (!state && vm.status === "loading") return <WorkspacePending view="websites" />;
  if (!state) {
    return (
      <ConnectorScreen
        provider="websites"
        failure={{ title: t("providers.websites.websitesCouldNotBeLoaded"), onRetry: () => void vm.reload() }}
      />
    );
  }
  const { websites, schedule, lastRun, running } = state;

  async function runNow() {
    setError("");
    const outcome = await vm.run();
    if (isFailure(outcome)) setError(outcome.message);
  }

  async function add(typed: string) {
    setDrawerError("");
    const listed = new Set(websites.map((website) => website.name));
    const outcome = await vm.add(typed);
    if (isFailure(outcome)) {
      setDrawerError(outcome.message);
      return;
    }
    setDrawer(undefined);
    // The server keeps the host name of what was typed, so the new name is read from its answer.
    const added = outcome.websites.find((website) => !listed.has(website.name));
    if (!added) return;
    markSaved(added.name);
    toast.done(t("providers.emailDomains.listed", { v0: added.name }));
  }

  async function saveInterval(hours: number) {
    const outcome = await vm.setInterval(hours);
    if (isFailure(outcome)) {
      setDrawerError(outcome.message);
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

  const overlays = (
    <>
      <AddWebsiteDrawer
        isOpen={drawer === "add"}
        busy={vm.busy}
        error={drawerError}
        onSave={(typed) => void add(typed)}
        onClose={() => setDrawer(undefined)}
      />
      <OverlayPresence value={drawer === "schedule"}>
        <ScheduleDialog
          enabled={schedule !== null}
          intervalHours={schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS}
          busy={vm.busy}
          error={drawerError}
          onSave={(hours) => void saveInterval(hours)}
          onClose={() => setDrawer(undefined)}
        />
      </OverlayPresence>
      <OverlayPresence value={removing}>
        {(active) => (
          <ConfirmDialog
            onClose={() => setRemoving(undefined)}
            title={t("providers.emailDomains.remove", { v0: active.name })}
            description={t("providers.emailDomains.theDomainIsNoLongerCheckedResultsAlready")}
            actionLabel={t("providers.emailDomains.remove2")}
            isBusy={vm.busy}
            error={active.error || undefined}
            onConfirm={() => void remove(active.name)}
          />
        )}
      </OverlayPresence>
    </>
  );

  const addButton = (variant: "primary" | "secondary") => (
    <Button
      id={ADD_WEBSITE_BUTTON_ID}
      label={t("providers.websites.addWebsite")}
      variant={variant}
      isDisabled={vm.busy}
      onClick={() => openDrawer("add")}
    />
  );

  if (websites.length === 0) {
    return (
      <ConnectorScreen provider="websites" overlays={overlays}>
        <Region title={t("connectors.websites")}>
          <EmptyState
            variant="first-use"
            placement="region"
            hint={t("providers.websites.whatIsRead")}
            action={(
              <>
                {addButton("primary")}
                <SetupGuideLinks isFlush guide={setupGuide("websites")} />
              </>
            )}
          >
            {t("providers.websites.noWebsitesYet")}
          </EmptyState>
        </Region>
      </ConnectorScreen>
    );
  }

  const isBusy = running || vm.busy;
  const actions: ConnectorActions = {
    label: t("providers.websites.websitesActions"),
    primary: {
      label: lastRun ? t("providers.common.runAgain") : t("providers.common.runNow"),
      loading: isBusy,
      disabled: isBusy,
      start: () => void runNow(),
    },
    schedule: {
      enabled: schedule !== null,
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
      {lastRun && (
        <MetadataListItem label={t("providers.common.latestRun")}>
          <DateText value={lastRun.finishedAt} withTime />
        </MetadataListItem>
      )}
      {schedule && (
        <MetadataListItem label={t("providers.common.nextRun")}>
          <DateText value={schedule.nextRunAt} withTime />
        </MetadataListItem>
      )}
    </Facts>
  );

  const rows = websiteTestRows(websites, (website, result) => setOpened({ website, result }));
  const isExample = rows.length > 0 && websites.every((website) => website.results.every((result) =>
    result.description === `${EXAMPLE_PREFIX}${result.statement}`
    && result.observations.some((observation) => observation.source === EXAMPLE_SOURCE)));

  return (
    <ConnectorScreen
      provider="websites"
      status={lastRun ? <ConnectorHealthText state={lastRun.complete ? "verified" : "degraded"} /> : undefined}
      actions={actions}
      notice={(
        <PageNotice
          loadError={vm.status === "error"}
          actionError={error}
          isExample={isExample}
          onRetry={() => void vm.reload()}
        />
      )}
      facts={facts}
      overlays={overlays}
      results={rows.length > 0 ? {
        rows,
        connection: { disconnected: false, running, nextRunAt: schedule?.nextRunAt ?? null, latestRun: null },
        gap: lastRun && !lastRun.complete ? t("providers.websites.someWebsitesCouldNotBeRead") : null,
      } : undefined}
    >
      {/* Inside the results, so that it judges the opened one as the rows do. */}
      <ResultDrawer
        website={opened?.website}
        result={opened?.result}
        exampleNoteShownInList={isExample}
        onClose={() => setOpened(undefined)}
      />
      {rows.length === 0 && (
        <ConnectorTestsRegion running={running}>
          <EmptyState
            variant="first-use"
            placement="region"
            hint={running
              ? t("providers.emailDomains.resultsAppearHereWhenTheRunEnds")
              : t("providers.websites.chooseRunNowToTestEachWebsite")}
          >
            {t("providers.common.notCheckedYet2")}
          </EmptyState>
        </ConnectorTestsRegion>
      )}

      <Region
        title={t("connectors.websites")}
        meta={t("providers.websites.websitesCount", { count: websites.length, amount: formatCount(websites.length) })}
        actions={addButton("secondary")}
      >
        <WebsitesTable
          websites={websites}
          busy={vm.busy}
          onRemove={(name) => setRemoving({ name, error: "" })}
          recentlySavedRowId={recentlySavedRowId}
          onRecentlySavedEnd={clearSaved}
        />
      </Region>
    </ConnectorScreen>
  );
}
