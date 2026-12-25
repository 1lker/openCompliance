import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { formatInlineCount, translate } from "../i18n/privacy";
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
  FilterFooter,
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
import { SafeguardsOutcome, ThreatsOutcome } from "./AssessmentOutcome";
import {
  countText,
  matchCountText,
  matchesAnswer,
  matchesRating,
  VersionStateText,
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

const TABS: readonly RecordTab[] = ["safeguards", "threats", "versions"];

function isRecordTab(value: string): value is RecordTab {
  return TABS.some((tab) => tab === value);
}

/** What completing a version leaves behind: the safeguards nobody answered and the threats nobody rated in it. */
function completeDescription(version: VersionSummary): string {
  const unanswered = version.safeguardsTotal - version.safeguardsAnswered;
  const unrated = version.threatsTotal - version.threatsRated;
  if (!unanswered && !unrated) return translate("hipaa.confirmDone");
  const safeguards = translate("hipaa.unanswered", { count: unanswered, value: formatInlineCount(unanswered) });
  const threats = translate("hipaa.unrated", { count: unrated, value: formatInlineCount(unrated) });
  const pending = unanswered && unrated
    ? translate("hipaa.bothPending", { unanswered: safeguards, unrated: threats })
    : unanswered ? safeguards : threats;
  return translate("hipaa.confirmPending", { pending });
}

/**
 * One HIPAA risk assessment (DESIGN.md pattern 1, record page; layouts.md template 2, record page with tabs): the
 * version on screen with how far it got, its safeguards and threats as tabs whose rows open a drawer, and its versions.
 * Complete version is the one primary while the newest version is open, Start new version once it is completed.
 */
function AssessmentRecordPage({ access, assessmentId, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  assessmentId: string;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("privacy");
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
    <Breadcrumbs label={t("hipaa.navigation")}>
      <BreadcrumbItem href={registerHref()}>{t("hipaa.riskAssessment")}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{assessment?.title ?? t("hipaa.assessment")}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detail.notFound) {
    return (
      <Page type="record" title={t("hipaa.assessment")} breadcrumbs={crumbs}>
        <RecordNotFound
          title={t("hipaa.notFound")}
          description={t("actions.recordNotFoundHint")}
          back={{ href: registerHref(), label: t("hipaa.back") }}
        />
      </Page>
    );
  }
  if (!assessment || !catalogue.data) {
    if (detail.isError || catalogue.isError) {
      return (
        <Page type="record" title={t("hipaa.assessment")} breadcrumbs={crumbs}>
          <PageFailure
            kind="load"
            title={t("hipaa.loadFailed")}
            action={(
              <Button label={t("actions.retry")} variant="secondary" onClick={() => {
                if (detail.isError) detail.retry();
                if (catalogue.isError) catalogue.retry();
              }} />
            )}
          />
        </Page>
      );
    }
    return (
      <Page type="record" hideHeader>
        <ContentStack>
          <WayfindingBreadcrumbs areaBreadcrumbs={host?.areaBreadcrumbs} screenBreadcrumbs={crumbs} />
          <PageSkeleton kind="record" label={t("hipaa.loading")} hasOutcome hasTabs />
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
  const { t } = useTranslation("privacy");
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
        toast.done(t("hipaa.versionCompleted", { version: formatInlineCount(completed.version.version) }));
      },
      "hipaa.completeFailed",
    );
  }

  function startNewVersion() {
    void start.run(
      (requestId, signal) => startVersion(access, assessment.id, requestId, signal),
      (started) => {
        sync.assessmentSaved(started);
        toast.done(t("hipaa.versionStarted", { version: formatInlineCount(started.version.version) }));
        if (route.version !== null) go({ version: null }, { replace: false });
      },
      "hipaa.startFailed",
    );
  }

  useEffect(() => {
    if (start.error) toast.failed(start.error);
  }, [start.error, toast]);

  const primaryAction = !isNewest ? undefined : shown.state === "open" ? (
    <Button label={t("hipaa.complete")} variant="primary" onClick={() => { complete.reset(); setConfirming(true); }} />
  ) : (
    <Button label={t("hipaa.start")} variant="primary" isLoading={start.busy} onClick={startNewVersion} />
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
      aria-label={t("hipaa.summary")}
      items={[
        { label: t("hipaa.version"), value: isNewest ? formatInlineCount(shown.version) : countText(shown.version, newest.version) },
        {
          label: t("hipaa.answeredSafeguards"),
          value: shown.safeguardsAnswered < shown.safeguardsTotal
            ? figureLink(filterHref({ tab: "safeguards", answer: "unanswered" }), answeredText)
            : answeredText,
        },
        {
          label: t("hipaa.ratedThreats"),
          value: shown.threatsRated < shown.threatsTotal
            ? figureLink(filterHref({ tab: "threats", rating: "unrated" }), ratedText)
            : ratedText,
        },
        {
          label: t("hipaa.highRisks"),
          value: shown.highRisks > 0
            ? figureLink(filterHref({ tab: "threats", rating: "high" }), formatInlineCount(shown.highRisks))
            : formatInlineCount(shown.highRisks),
        },
        shown.completedAt && shown.completedBy
          ? { label: t("hipaa.completed"), value: <Person person={shown.completedBy} secondary={<DateText value={shown.completedAt} />} inline /> }
          : { label: t("hipaa.opened"), value: <Person person={shown.openedBy} secondary={<DateText value={shown.openedAt} />} inline /> },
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
      aria-label={t("hipaa.sections")}
    >
      {TABS.map((tab) => (
        <Tab key={tab} id={tabId(tab)} panelId={panelId(tab)} value={tab} label={t(`hipaa.tabs.${tab}`)} endContent={<TabCount value={formatNumber(totals[tab])} />} />
      ))}
    </TabList>
  );

  /** The newest version on the tab and filter on screen, from an older completed one. */
  const newestHref = recordHref(assessment.id, { tab: route.tab, answer: route.answer, rating: route.rating });
  const notice = refreshFailed ? (
    <PageFailure
      kind="refresh"
      announcement="alert"
      title={t("hipaa.refreshFailed")}
      description={t("hipaa.lastLoaded")}
      action={<Button label={t("actions.retry")} variant="secondary" onClick={onRetry} />}
    />
  ) : shown.state === "completed" ? (
    <Text color="secondary">
      {t("hipaa.completedNotice", { version: formatInlineCount(shown.version), total: formatInlineCount(newest.version) })}
      {!isNewest && (
        <>
          {" "}
          <TextLink href={newestHref}>{t("hipaa.openVersion", { version: formatInlineCount(newest.version) })}</TextLink>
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
      label={t("hipaa.filterSafeguards")}
      count={matchCountText(safeguardMatches, catalogue.safeguards.length, route.answer !== "all", "safeguard")}
    >
      <FilterSelector
        label={t("hipaa.answer")}
        isLabelHidden
        value={route.answer}
        defaultValue="all"
        options={[
          { value: "all", label: t("hipaa.allAnswers") },
          { value: "unanswered", label: t("hipaa.notAnswered") },
          { value: "gaps", label: t("hipaa.gaps") },
        ]}
        onChange={(value) => go({ answer: isAnswerFilter(value) ? value : "all", peek: null }, { replace: true })}
      />
    </FilterBar>
  ) : route.tab === "threats" ? (
    <FilterBar
      label={t("hipaa.filterThreats")}
      count={matchCountText(threatMatches, catalogue.threats.length, route.rating !== "all", "threat")}
    >
      <FilterSelector
        label={t("hipaa.rating")}
        isLabelHidden
        value={route.rating}
        defaultValue="all"
        options={[
          { value: "all", label: t("hipaa.allRatings") },
          { value: "unrated", label: t("hipaa.notRated") },
          { value: "high", label: t("hipaa.level.high") },
        ]}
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
          title={t("hipaa.confirmTitle", { version: formatInlineCount(shown.version) })}
          description={completeDescription(shown)}
          cancelLabel={t("actions.cancel")}
          actionLabel={t("hipaa.complete")}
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
      secondaryActions={<Button label={t("hipaa.export")} variant="secondary" href={versionExportHref(assessment.id, shown.version)} />}
      tabs={tabs}
      tabPanel={{ id: panelId(route.tab), labelledBy: tabId(route.tab) }}
      toolbar={toolbar}
      plainFacts
      leadFacts={[t("hipaa.answeredSafeguards"), t("hipaa.ratedThreats")]}
      facts={facts}
      notice={notice}
      isBusy={isFetching}
      overlays={overlays}
    >
      {route.tab === "safeguards" && <SafeguardsOutcome assessment={assessment} />}
      {route.tab === "threats" && <ThreatsOutcome assessment={assessment} />}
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
              action={<Button label={t("hipaa.clear")} variant="secondary" onClick={() => go({ answer: "all" }, { replace: true })} />}
            >
              {t("hipaa.noSafeguards")}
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
              action={<Button label={t("hipaa.clear")} variant="secondary" onClick={() => go({ rating: "all" }, { replace: true })} />}
            >
              {t("hipaa.noThreats")}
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
      {route.tab === "safeguards" && (
        <FilterFooter total={catalogue.safeguards.length} matching={safeguardMatches}
          onClear={safeguardMatches ? () => go({ answer: "all" }, { replace: true }) : undefined} />
      )}
      {route.tab === "threats" && (
        <FilterFooter total={catalogue.threats.length} matching={threatMatches}
          onClear={threatMatches ? () => go({ rating: "all" }, { replace: true }) : undefined} />
      )}
    </Page>
  );
}

export default AssessmentRecordPage;
