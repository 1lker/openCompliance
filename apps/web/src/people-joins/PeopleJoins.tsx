import { useTranslation } from "react-i18next";
import { translate } from "../i18n/people";
import { i18n } from "../i18n";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { providerDisplay } from "../connectors/providerDisplay";
import { connectionHeaderLinks } from "../connectors/connectionMenu";
import { evidenceHref } from "../overview-workflow/workflowState";
import { workspaceHref } from "../routes/paths";
import { ApiError, isAuthError } from "../shared/apiError";
import { reasonText, testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  EmptyState,
  Facts,
  InlineFacts,
  ListRow,
  Page,
  PageFailure,
  PageHeaderMenu,
  Region,
  RegisterTable,
  Rows,
  TightStack,
} from "../ui/layout";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import { PeopleStatus } from "../people-register/PeopleStatus";
import { WorkspacePending } from "../WorkspaceFeedback";
import ImportDrawer from "./ImportDrawer";
import {
  PEOPLE_JOINS_TESTS,
  SOURCE_KIND_LABELS,
  importedAfterRunText,
  peopleCount,
  recordCount,
  type ImportKind,
} from "./text";
import type {
  PeopleJoinsApiTrainingSnapshotSummary,
  PeopleJoinsRunResult,
  PeopleJoinsRunSummary,
  PeopleJoinsScreeningImportSummary,
  PeopleJoinsStatus,
  PeopleJoinsTrainingImportSummary,
} from "./transport";
import { usePeopleJoins } from "./usePeopleJoins";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";
import { setupGuide } from "../connector-coverage/display";
import { SetupGuideLinks } from "../ui/GuideLinks";

const PEOPLE_JOINS_MARK = { kind: "connector", id: "people_joins" } as const;

const COVERAGES: Record<"complete" | "partial" | "unknown", Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

type TestRow = {
  ruleId: string;
  title: string;
  result: CheckResult;
  coverage: Coverage | null;
  /** Why the check read only part of its input, when the run on this page said so. */
  why: string | null;
  checkedAt: string | null;
  checkId: string | null;
};

/** The three checks as the latest run left them; the run answered on this page adds each one's coverage and reason. */
function testRows(latestRun: PeopleJoinsRunSummary | null, answered: PeopleJoinsRunResult | undefined): TestRow[] {
  const detail = answered && latestRun && answered.run.id === latestRun.id ? answered : undefined;
  return PEOPLE_JOINS_TESTS.map((test) => {
    const coverage = detail?.[test.key];
    return {
      ruleId: test.ruleId,
      title: test.title,
      // The transport decodes every outcome as a check status.
      result: latestRun ? latestRun.outcomes[test.key] as CheckResult : "not_run",
      // Full coverage is what a pass already says; only a gap is named.
      coverage: coverage && coverage.coverage !== "complete" ? COVERAGES[coverage.coverage] : null,
      why: coverage && coverage.reasons.length > 0 ? reasonText(coverage.reasons) : null,
      checkedAt: latestRun ? latestRun.finishedAt : null,
      checkId: latestRun ? latestRun[test.checkIdKey] : null,
    };
  });
}

function TestsTable({ rows }: { rows: readonly TestRow[] }) {
  const { t } = useTranslation("people");
  const result = (row: TestRow) => (
    <TightStack>
      <CheckResultBadge result={row.result} />
      {row.coverage && <CoverageText coverage={row.coverage} detail={row.why ?? undefined} />}
    </TightStack>
  );
  const checked = (row: TestRow) => (row.checkedAt ? (
    <TightStack>
      <DateText value={row.checkedAt} withTime />
      {row.checkId && <ActionLink isFlush href={evidenceHref(row.checkId)} label={t("peopleJoins.openCheck")} />}
    </TightStack>
  ) : null);
  const narrowColumns: TableColumn<TestRow>[] = [{
    key: "test",
    header: t("peopleJoins.test"),
    width: proportional(1),
    renderCell: (row) => (
      <TightStack>
        <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
        {result(row)}
        {checked(row)}
      </TightStack>
    ),
  }];
  const columns: TableColumn<TestRow>[] = [
    {
      key: "test",
      header: t("peopleJoins.test"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>,
    },
    { key: "result", header: t("peopleJoins.result"), width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: result },
    { key: "checked", header: t("peopleJoins.checked"), width: proportional(1.1, { minWidth: 0 }), renderCell: checked },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={t("peopleJoins.peopleJoinsTests")}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

type RecordsSource = {
  /** Names the record: the file's name, or the source's when it came from no file. */
  title: string;
  /** The source's own name, when the title is the file's. */
  sourceName: string | null;
  kind: string;
  recordCount: number;
  complete: boolean;
  at: string;
  atLabel: string;
};

function fileSource(file: PeopleJoinsScreeningImportSummary | PeopleJoinsTrainingImportSummary): RecordsSource {
  return {
    title: file.fileName ?? file.sourceName,
    sourceName: file.fileName ? file.sourceName : null,
    kind: SOURCE_KIND_LABELS[file.sourceKind],
    recordCount: file.recordCount,
    complete: file.complete,
    at: file.importedAt,
    atLabel: translate("peopleJoins.imported"),
  };
}

function snapshotSource(snapshot: PeopleJoinsApiTrainingSnapshotSummary): RecordsSource {
  return {
    title: providerDisplay[snapshot.provider].label,
    sourceName: null,
    kind: translate("peopleJoins.reportingAPI"),
    recordCount: snapshot.recordCount,
    complete: snapshot.complete,
    at: snapshot.asOf,
    atLabel: translate("peopleJoins.asOf"),
  };
}

/** What the latest file or API read supplied, one row each: its name, how many records, whether it was whole, and when. */
function RecordsRows({ label, sources }: { label: string; sources: readonly RecordsSource[] }) {
  return (
    <Rows kind="records" aria-label={label}>
      {sources.map((source) => (
        <ListRow
          key={`${source.title}:${source.at}`}
          title={source.title}
          status={source.complete ? undefined : <PeopleStatus kind="people_joins_roster" state="partial_export" />}
          meta={(
            <InlineFacts
              items={[
                source.sourceName,
                source.kind,
                recordCount(source.recordCount),
                <>{source.atLabel} <DateText value={source.at} withTime /></>,
              ]}
            />
          )}
        />
      ))}
    </Rows>
  );
}

/**
 * The roster the checks join: its HR sources and people, and what keeps the checks from reading all of it. With no
 * roster, a connected HR system has not collected one yet; with none connected, also after a disconnect, none will be.
 */
function rosterFact(status: PeopleJoinsStatus): ReactNode {
  const roster = status.hrRosterSources;
  if (!roster) {
    const connected = status.connectedHrProviders;
    if (connected.length === 0) return <ConnectorHealthText state="not_configured" />;
    return (
      <TightStack>
        <Text>{new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(connected.map((provider) => providerDisplay[provider].label))}</Text>
        <CoverageText coverage="not_started" />
      </TightStack>
    );
  }
  // A roster not read in full lists nobody, so its count would read as an empty roster.
  if (!roster.complete) {
    return (
      <TightStack>
        <Text>{roster.sourceLabel}</Text>
        <CoverageText coverage="partly_collected" />
      </TightStack>
    );
  }
  const sources = translate("peopleJoins.sourcePeople", { source: roster.sourceLabel, people: peopleCount(roster.peopleCount) });
  if (roster.conflictCount === 0) return sources;
  // People whose HR records conflict are left out of the roster, and the checks cannot judge them.
  return (
    <TightStack>
      <Text>{sources}</Text>
      <PeopleStatus kind="people_joins_roster" state="records_conflict" detail={peopleCount(roster.conflictCount)} />
    </TightStack>
  );
}

function runFailureText(failure: unknown): string {
  return failure instanceof ApiError && failure.status === 409
    ? translate("peopleJoins.runConflict")
    : translate("peopleJoins.theChecksCouldNotRunTryAgain");
}

/**
 * People joins: the HR roster joined with the screening and training files an operator imports, and the three checks
 * that join feeds. The server validates every file; this page shows what it kept or why it refused the whole file.
 */
export default function PeopleJoins({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation("people");
  const toast = useActionToast();
  const { status, lastRun, importScreening, importTraining, run } = usePeopleJoins(access);
  const [importing, setImporting] = useState<ImportKind>();

  const failure = status.error;
  if (failure instanceof ControlScopeError || (failure instanceof ApiError && failure.status === 403)) {
    return (
      <Page type="connection" mark={PEOPLE_JOINS_MARK} actions={null}>
        <PageUnavailable reason="role" />
      </Page>
    );
  }
  if (!status.data) {
    // A 401 is the session ending: the shell takes the person to sign in, so the page only waits.
    if (!status.isError || (failure instanceof ApiError && failure.status === 401)) return <WorkspacePending view="people-joins" />;
    return (
      <Page type="connection" mark={PEOPLE_JOINS_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("peopleJoins.peopleJoinsCouldNotBeLoaded")}
          onRetry={() => void status.refetch()}
        />
      </Page>
    );
  }

  const state = status.data;
  const latestRun = state.latestRun;

  function startRun() {
    toast.clearFailures();
    run.mutate(undefined, {
      onSuccess: () => toast.done(translate("peopleJoins.checksRun")),
      onError: (failure) => {
        if (isAuthError(failure)) return;
        toast.failed(runFailureText(failure), { retry: startRun });
      },
    });
  }

  const runButton = (
    <Button
      label={latestRun ? t("peopleJoins.runAgain") : t("peopleJoins.runNow")}
      variant={latestRun ? "secondary" : "primary"}
      isLoading={run.isPending}
      isDisabled={run.isPending}
      onClick={startRun}
    />
  );
  const menu = (
    <PageHeaderMenu
      label={t("peopleJoins.peopleJoinsActions")}
      items={[{ label: t("peopleJoins.manageConnectors"), href: workspaceHref("connectors") }, ...connectionHeaderLinks]}
    />
  );

  const importOpen = importing !== undefined;
  const screening = state.latestScreeningImport;
  const training: RecordsSource[] = [
    ...(state.latestTrainingImport ? [fileSource(state.latestTrainingImport)] : []),
    ...state.apiTrainingSnapshots.map(snapshotSource),
  ];

  // The join reads no account of its own. Before anything exists for it to read (no HR roster, no HR system
  // connected, no imported file or training snapshot, no run) it is not connected. Any other state, and every
  // problem state the server reports, is shown as the server reports it.
  const hasNothingToRead = (state.health === "verified" || state.health === "configured")
    && !state.hrRosterSources
    && state.connectedHrProviders.length === 0
    && !screening
    && training.length === 0
    && !latestRun;

  return (
    <Page
      type="connection"
      mark={PEOPLE_JOINS_MARK}
      status={<ConnectorHealthText state={hasNothingToRead ? "not_configured" : state.health} />}
      primaryAction={!latestRun ? runButton : undefined}
      secondaryActions={!latestRun ? menu : undefined}
      actions={latestRun ? <>{runButton}{menu}</> : undefined}
      notice={status.isRefetchError ? (
        <PageFailure
          kind="refresh"
          headingLevel={2}
          announcement="alert"
          title={t("peopleJoins.theLatestResultsCouldNotBeLoaded")}
          onRetry={() => void status.refetch()}
        />
      ) : undefined}
      facts={(
        <Facts placement="page">
          <MetadataListItem label={t("peopleJoins.hrRoster")}>{rosterFact(state)}</MetadataListItem>
          <MetadataListItem label={t("peopleJoins.rosterAsOf")}>
            {state.hrRosterSources ? <DateText value={state.hrRosterSources.asOf} withTime /> : null}
          </MetadataListItem>
          <MetadataListItem label={t("peopleJoins.latestRun")}>
            {latestRun ? <DateText value={latestRun.finishedAt} withTime /> : t("peopleJoins.noRunYet")}
          </MetadataListItem>
        </Facts>
      )}
      overlays={(
        <>
          <ImportDrawer
            kind="screening"
            isOpen={importing === "screening"}
            isSubmitting={importScreening.isPending}
            onClose={() => setImporting(undefined)}
            onImport={async (upload) => {
              await importScreening.mutateAsync(upload);
              setImporting(undefined);
              toast.done(t("peopleJoins.screeningFileImported"));
            }}
          />
          <ImportDrawer
            kind="training"
            isOpen={importing === "training"}
            isSubmitting={importTraining.isPending}
            onClose={() => setImporting(undefined)}
            onImport={async (upload, sourceKind) => {
              await importTraining.mutateAsync({ upload, sourceKind });
              setImporting(undefined);
              toast.done(t("peopleJoins.trainingFileImported"));
            }}
          />
        </>
      )}
    >
      <Region title={t("peopleJoins.tests")}>
        {latestRun && state.importsAfterLatestRun.length > 0 && (
          <Text as="p" color="secondary" role="status">{importedAfterRunText(state.importsAfterLatestRun)}</Text>
        )}
        {latestRun && !latestRun.complete && (
          <Text as="p" color="secondary" role="status">
            {t("peopleJoins.incompleteInputs")}
          </Text>
        )}
        <TestsTable rows={testRows(latestRun, lastRun)} />
      </Region>

      <Region
        title={t("peopleJoins.screeningRecords")}
        actions={(
          <Button
            label={t("peopleJoins.importScreeningFile")}
            variant="secondary"
            isDisabled={importOpen}
            onClick={() => { toast.clearFailures(); setImporting("screening"); }}
          />
        )}
      >
        {screening ? (
          <RecordsRows label={t("peopleJoins.screeningRecords")} sources={[fileSource(screening)]} />
        ) : (
          <EmptyState variant="first-use" placement="region" hint={t("peopleJoins.setup")}
            action={<SetupGuideLinks isFlush guide={setupGuide("people_joins")} />}>
            {t("peopleJoins.noScreeningFileImportedYet")}
          </EmptyState>
        )}
      </Region>

      <Region
        title={t("peopleJoins.trainingRecords")}
        actions={(
          <Button
            label={t("peopleJoins.importTrainingFile")}
            variant="secondary"
            isDisabled={importOpen}
            onClick={() => { toast.clearFailures(); setImporting("training"); }}
          />
        )}
      >
        {training.length > 0 ? (
          <RecordsRows label={t("peopleJoins.trainingRecords")} sources={training} />
        ) : (
          <EmptyState variant="first-use" placement="region">{t("peopleJoins.noTrainingFileImportedYet")}</EmptyState>
        )}
      </Region>
    </Page>
  );
}
