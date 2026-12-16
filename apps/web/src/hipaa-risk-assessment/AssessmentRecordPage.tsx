import { TabCount } from "../ui/layout/TabCount";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState, type ReactNode, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  EmptyState,
  Facts,
  FilterBar,
  FilterSelector,
  Page,
  PageFailure,
  useTabPanelIds,
} from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { RecordNotFound } from "../ui/states";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import {
  answerFilterOptions,
  countText,
  matchCountText,
  matchesAnswer,
  matchesRating,
  nounCount,
  ratingFilterOptions,
  VersionStateText,
  versionText,
} from "./labels";
import { useAssessment, useAssessmentCacheSync, useCatalogue } from "./queries";
import {
  buildRecordSearch,
  isAnswerFilter,
  isRatingFilter,
  parseRecordRoute,
  recordHref,
  registerHref,
  type RecordPeek,
  type RecordRoute,
  type RecordTab,
} from "./route";
import { SafeguardDrawer } from "./SafeguardDrawer";
import { SafeguardsTab } from "./SafeguardsTab";
import { ThreatDrawer } from "./ThreatDrawer";
import { ThreatsTab } from "./ThreatsTab";
import { completeVersion, startVersion, versionExportHref, type Assessment, type Catalogue, type VersionSummary } from "./transport";
import { useAssessmentWrite } from "./useAssessmentWrite";
import { VersionsTab } from "./VersionsTab";
import { TextLink } from "../ui/layout/TextLink";

const TAB_LABELS: Record<RecordTab, string> = {
  safeguards: "Safeguards",
  threats: "Threats",
  versions: "Versions",
};

function isRecordTab(value: string): value is RecordTab {
  return value in TAB_LABELS;
}

/** What completing a version leaves behind: the safeguards nobody answered and the threats nobody rated in it. */
function completeDescription(version: VersionSummary): string {
  const unanswered = version.safeguardsTotal - version.safeguardsAnswered;
  const unrated = version.threatsTotal - version.threatsRated;
  const open = [
    unanswered > 0 && `${nounCount(unanswered, "safeguard is", "safeguards are")} not answered`,
    unrated > 0 && `${nounCount(unrated, "threat is", "threats are")} not rated`,
  ].filter((part): part is string => Boolean(part));
  const lead = open.length > 0 ? `${open.join(" and ")} in this version. ` : "";
  return `${lead}Its answers and ratings can no longer change.`;
}

/**
 * One HIPAA risk assessment (DESIGN.md pattern 1, record page; layouts.md template 2, record page with tabs): the
 * version on screen with how far it got, its safeguards and threats as tabs whose rows open a drawer, and its versions.
 * Complete version is the one primary while the newest version is open, Start new version once it is completed.
 */
export function AssessmentRecordPage({ access, assessmentId, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  assessmentId: string;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const route = parseRecordRoute(search);
  const detail = useAssessment(access, assessmentId, route.version, onAccessChange);
  const catalogue = useCatalogue(access, onAccessChange);
  const host = usePageHostContext();
  const heading = useRef<HTMLHeadingElement>(null);
  const assessment = detail.data;
  useRecordTitle(assessment?.title);
  const loadedId = assessment?.id;
  useEffect(() => { if (loadedId) heading.current?.focus(); }, [loadedId]);

  const crumbs = (
    <Breadcrumbs label="Assessment navigation">
      <BreadcrumbItem href={registerHref()}>Risk assessment</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{assessment?.title ?? "Assessment"}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detail.notFound) {
    return (
      <Page type="record" title="Assessment" breadcrumbs={crumbs}>
        <RecordNotFound title="Assessment not found" back={{ href: registerHref(), label: "Back to assessments" }} />
      </Page>
    );
  }
  if (!assessment || !catalogue.data) {
    if (detail.isError || catalogue.isError) {
      return (
        <Page type="record" title="Assessment" breadcrumbs={crumbs}>
          <PageFailure
            kind="load"
            title="The assessment could not be loaded."
            onRetry={() => {
              if (detail.isError) detail.retry();
              if (catalogue.isError) catalogue.retry();
            }}
          />
        </Page>
      );
    }
    return (
      <Page type="record" hideHeader>
        <ContentStack>
          <WayfindingBreadcrumbs areaBreadcrumbs={host?.areaBreadcrumbs} screenBreadcrumbs={crumbs} />
          <PageSkeleton kind="record" label="Loading assessment" />
        </ContentStack>
      </Page>
    );
  }

  return (
    <LoadedAssessment
      key={`${assessment.id}:${assessment.version.version}`}
      access={access}
      assessment={assessment}
      catalogue={catalogue.data}
      route={route}
      crumbs={crumbs}
      headingRef={heading}
      isFetching={detail.isFetching}
      refreshFailed={detail.isError}
      onRetry={detail.retry}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}

function LoadedAssessment({
  access, assessment, catalogue, route, crumbs, headingRef, isFetching, refreshFailed, onRetry, onNavigateSearch, onAccessChange,
}: {
  access: WorkspaceAccess;
  assessment: Assessment;
  catalogue: Catalogue;
  route: RecordRoute;
  crumbs: ReactNode;
  headingRef: RefObject<HTMLHeadingElement | null>;
  isFetching: boolean;
  refreshFailed: boolean;
  onRetry: () => void;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const sync = useAssessmentCacheSync(access);
  const toast = useActionToast();
  const { tabId, panelId } = useTabPanelIds<RecordTab>();
  const [confirming, setConfirming] = useState(false);
  const complete = useAssessmentWrite(onAccessChange, onRetry);
  const start = useAssessmentWrite(onAccessChange, onRetry);

  const shown = assessment.version;
  const newest = assessment.versions[0] ?? shown;
  const isNewest = shown.version === newest.version;
  const isEditable = isNewest && shown.state === "open";

  const go = (next: Partial<RecordRoute>, options: NavigateSearchOptions) =>
    onNavigateSearch(buildRecordSearch(assessment.id, { ...route, ...next }), options);
  const openPeek = (peek: RecordPeek) => go({ peek }, { replace: route.peek !== null, settled: true });
  const closePeek = () => go({ peek: null }, { unwindPeek: true, settled: true });

  function confirmComplete() {
    void complete.run(
      (_requestId, signal) => completeVersion(access, assessment.id, signal),
      (completed) => {
        sync.assessmentSaved(completed);
        setConfirming(false);
        toast.done(`${versionText(completed.version.version)} completed`);
      },
      "The version could not be completed. Try again.",
    );
  }

  function startNewVersion() {
    void start.run(
      (requestId, signal) => startVersion(access, assessment.id, requestId, signal),
      (started) => {
        sync.assessmentSaved(started);
        toast.done(`${versionText(started.version.version)} started`);
        if (route.version !== null) go({ version: null }, { replace: false });
      },
      "The new version could not be started. Try again.",
    );
  }

  useEffect(() => {
    if (start.error) toast.failed(start.error);
  }, [start.error, toast]);

  const primaryAction = !isNewest ? undefined : shown.state === "open" ? (
    <Button label="Complete version" variant="primary" onClick={() => { complete.reset(); setConfirming(true); }} />
  ) : (
    <Button label="Start new version" variant="primary" isLoading={start.busy} onClick={startNewVersion} />
  );

  /** The page at this version with one tab's filter set, so a header figure opens the rows it counts. */
  const filterHref = (next: Partial<RecordRoute>) => recordHref(assessment.id, { version: route.version, ...next });
  /**
   * A figure that opens its rows, as words inside a fact (DESIGN.md 4.4): a semibold TextLink, on its text's line like a
   * link in running text, so it lines up with the plain figures beside it at every width.
   */
  const figureLink = (href: string, figure: string) => <Text><TextLink href={href}>{figure}</TextLink></Text>;
  const answeredText = countText(shown.safeguardsAnswered, shown.safeguardsTotal);
  const ratedText = countText(shown.threatsRated, shown.threatsTotal);

  const facts = (
    <Facts
      placement="page"
      aria-label="Assessment summary"
      items={[
        { label: "Version", value: isNewest ? String(shown.version) : countText(shown.version, newest.version) },
        {
          label: "Safeguards answered",
          value: shown.safeguardsAnswered < shown.safeguardsTotal
            ? figureLink(filterHref({ tab: "safeguards", answer: "unanswered" }), answeredText)
            : answeredText,
        },
        {
          label: "Threats rated",
          value: shown.threatsRated < shown.threatsTotal
            ? figureLink(filterHref({ tab: "threats", rating: "unrated" }), ratedText)
            : ratedText,
        },
        {
          label: "High risks",
          value: shown.highRisks > 0
            ? figureLink(filterHref({ tab: "threats", rating: "high" }), String(shown.highRisks))
            : String(shown.highRisks),
        },
        shown.completedAt && shown.completedBy
          ? { label: "Completed", value: <Person person={shown.completedBy} secondary={<DateText value={shown.completedAt} />} inline /> }
          : { label: "Opened", value: <Person person={shown.openedBy} secondary={<DateText value={shown.openedAt} />} inline /> },
      ]}
    />
  );

  const totals = {
    safeguards: catalogue.safeguards.length,
    threats: catalogue.threats.length,
    versions: assessment.versions.length,
  };
  const tabs = (
    <TabList
      role="tablist"
      value={route.tab}
      onChange={(value) => go({ tab: isRecordTab(value) ? value : "safeguards", peek: null }, { replace: true })}
      aria-label="Assessment sections"
    >
      {(Object.keys(TAB_LABELS) as RecordTab[]).map((tab) => (
        <Tab key={tab} id={tabId(tab)} panelId={panelId(tab)} value={tab} label={TAB_LABELS[tab]} endContent={<TabCount value={totals[tab]} />} />
      ))}
    </TabList>
  );

  /** The newest version on the tab and filter on screen, from an older completed one. */
  const newestHref = recordHref(assessment.id, { tab: route.tab, answer: route.answer, rating: route.rating });
  const notice = refreshFailed ? (
    <PageFailure
      kind="refresh"
      announcement="alert"
      title="The assessment could not be refreshed."
      description="Showing the last loaded version."
      onRetry={onRetry}
    />
  ) : shown.state === "completed" ? (
    <Text color="secondary">
      {`${versionText(shown.version)} of ${newest.version} is completed and can no longer change.`}
      {!isNewest && (
        <>
          {" "}
          <TextLink href={newestHref}>{`Open ${versionText(newest.version).toLowerCase()}`}</TextLink>
        </>
      )}
    </Text>
  ) : undefined;

  const answerOf = new Map(assessment.safeguards.map((answer) => [answer.safeguardId, answer]));
  const ratingOf = new Map(assessment.threats.map((rating) => [rating.threatKey, rating]));
  const safeguardMatches = catalogue.safeguards.filter(({ id }) => matchesAnswer(answerOf.get(id), route.answer)).length;
  const threatMatches = catalogue.threats.filter(({ key }) => matchesRating(ratingOf.get(key), route.rating)).length;

  const toolbar = route.tab === "safeguards" ? (
    <FilterBar
      label="Filter safeguards"
      count={matchCountText(safeguardMatches, catalogue.safeguards.length, route.answer !== "all", "safeguard", "safeguards")}
    >
      <FilterSelector
        label="Answer"
        isLabelHidden
        value={route.answer}
        defaultValue="all"
        options={answerFilterOptions}
        onChange={(value) => go({ answer: isAnswerFilter(value) ? value : "all", peek: null }, { replace: true })}
      />
    </FilterBar>
  ) : route.tab === "threats" ? (
    <FilterBar
      label="Filter threats"
      count={matchCountText(threatMatches, catalogue.threats.length, route.rating !== "all", "threat", "threats")}
    >
      <FilterSelector
        label="Rating"
        isLabelHidden
        value={route.rating}
        defaultValue="all"
        options={ratingFilterOptions}
        onChange={(value) => go({ rating: isRatingFilter(value) ? value : "all", peek: null }, { replace: true })}
      />
    </FilterBar>
  ) : undefined;

  const peekSafeguard = route.peek?.kind === "safeguard"
    ? catalogue.safeguards.find(({ id }) => route.peek?.kind === "safeguard" && id === route.peek.id)
    : undefined;
  const peekThreat = route.peek?.kind === "threat"
    ? catalogue.threats.find(({ key }) => route.peek?.kind === "threat" && key === route.peek.key)
    : undefined;

  const overlays = (
    <>
      <OverlayPresence value={peekSafeguard}>
        {(safeguard) => (
          <SafeguardDrawer
            key={safeguard.id}
            access={access}
            assessment={assessment}
            safeguard={safeguard}
            answer={assessment.safeguards.find(({ safeguardId }) => safeguardId === safeguard.id)}
            isEditable={isEditable}
            onClose={closePeek}
            onAccessChange={onAccessChange}
            onStale={onRetry}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={peekThreat}>
        {(threat) => (
          <ThreatDrawer
            key={threat.key}
            access={access}
            assessment={assessment}
            threat={threat}
            rating={assessment.threats.find(({ threatKey }) => threatKey === threat.key)}
            isEditable={isEditable}
            onClose={closePeek}
            onAccessChange={onAccessChange}
            onStale={onRetry}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={confirming}>
        <ConfirmDialog
          title={`Complete ${versionText(shown.version).toLowerCase()}?`}
          description={completeDescription(shown)}
          actionLabel="Complete version"
          actionVariant="primary"
          isBusy={complete.busy}
          error={complete.error || undefined}
          onClose={() => setConfirming(false)}
          onConfirm={confirmComplete}
        />
      </OverlayPresence>
    </>
  );

  return (
    <Page
      type="record"
      breadcrumbs={crumbs}
      title={assessment.title}
      status={<VersionStateText state={shown.state} />}
      headingRef={headingRef}
      primaryAction={primaryAction}
      secondaryActions={<Button label="Export CSV" variant="secondary" href={versionExportHref(assessment.id, shown.version)} />}
      tabs={tabs}
      tabPanel={{ id: panelId(route.tab), labelledBy: tabId(route.tab) }}
      toolbar={toolbar}
      facts={facts}
      notice={notice}
      isBusy={isFetching}
      overlays={overlays}
    >
      {route.tab === "safeguards" ? (
        <SafeguardsTab
          safeguards={catalogue.safeguards}
          answers={assessment.safeguards}
          filter={route.answer}
          openId={route.peek?.kind === "safeguard" ? route.peek.id : null}
          hrefFor={(id) => recordHref(assessment.id, { ...route, peek: { kind: "safeguard", id } })}
          onOpen={(id) => openPeek({ kind: "safeguard", id })}
          empty={(
            <EmptyState
              variant="no-results"
              headingLevel={2}
              action={<Button label="Clear filter" variant="secondary" onClick={() => go({ answer: "all" }, { replace: true })} />}
            >
              No safeguards match.
            </EmptyState>
          )}
        />
      ) : route.tab === "threats" ? (
        <ThreatsTab
          threats={catalogue.threats}
          ratings={assessment.threats}
          filter={route.rating}
          openKey={route.peek?.kind === "threat" ? route.peek.key : null}
          hrefFor={(key) => recordHref(assessment.id, { ...route, peek: { kind: "threat", key } })}
          onOpen={(key) => openPeek({ kind: "threat", key })}
          empty={(
            <EmptyState
              variant="no-results"
              headingLevel={2}
              action={<Button label="Clear filter" variant="secondary" onClick={() => go({ rating: "all" }, { replace: true })} />}
            >
              No threats match.
            </EmptyState>
          )}
        />
      ) : (
        <VersionsTab
          versions={assessment.versions}
          shownVersion={shown.version}
          hrefFor={(version) => recordHref(assessment.id, {
            tab: "versions",
            version: version === newest.version ? null : version,
          })}
        />
      )}
    </Page>
  );
}

export default AssessmentRecordPage;
