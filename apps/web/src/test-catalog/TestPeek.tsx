import { formatInlineCount } from "../i18n/securityOperations";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { Fragment, useCallback } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useRunHref } from "../audit-engagements/reviewerRunLinks";
import { setupGuideHref } from "../connector-coverage/display";
import { providerDisplay } from "../connectors/providerDisplay";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { peopleJoinsQuery } from "../people-joins/queries";
import { viewForPath } from "../routes/paths";
import { DateText } from "../ui/DateText";
import {
  Facts,
  FoldedRows,
  InlineFact,
  InlineFacts,
  InlineRow,
  MachineText,
  PageFailure,
  RequirementCode,
  Rows,
  TightStack,
} from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { partitionRequirementGroups, type RequirementGroup } from "./activeFrameworks";
import {
  cadenceText,
  EntryState,
  firstSentence,
  lastCompleteRun,
  runInsufficientReason,
  setupActionLabel,
  versionLabel,
} from "./display";
import { testRecordHref, type CatalogFilters, type TestTab } from "./route";
import { changesSettings } from "./TestSettings";
import { readRule, type TestCatalogEntry, type TestRuleDetail, type TestRun } from "./transport";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

/** Matches DESIGN.md pattern 4's recent-items summary count (five recent items). */
const RECENT_RUNS_LIMIT = 5;

function opensSetup(access: WorkspaceAccess, entry: TestCatalogEntry): boolean {
  const { href } = providerDisplay[entry.provider].setup;
  if (href === null) return false;
  const view = viewForPath(href);
  return access.role === "operator" && view !== undefined && !lacksViewCapability(access, view);
}

/** Distinct controls (for operators) plus mapped requirements, matching the Mappings tab count. */
export function testMappingsCount(detail: TestRuleDetail, reviewer: boolean): number {
  if (reviewer) return detail.entry.requirements.length;
  const controlIds = new Set([
    ...detail.intendedControls.map((control) => control.controlId),
    ...detail.controls.map((control) => control.controlId),
  ]);
  return controlIds.size + detail.entry.requirements.length;
}

function PeekRunItem({ run, href, ruleId }: { run: TestRun; href?: string; ruleId?: string }) {
  const { t } = useTranslation("security-operations");
  const text = run.pullRequest != null
    ? t("tests.pullRequest", { number: run.pullRequest })
    : <DateText value={run.checkedAt} withTime />;
  const label = href ? <TextLink href={href}>{text}</TextLink> : <Text>{text}</Text>;
  const detail = runInsufficientReason(run, ruleId);
  return (
    <ListItem
      label={label}
      description={(
        <TightStack>
          <InlineFacts>
            <InlineFact><MachineText as="span" type="supporting">{run.targetName}</MachineText></InlineFact>
            {run.pullRequest != null && <InlineFact><DateText value={run.checkedAt} withTime /></InlineFact>}
            <InlineFact>{run.versionKnown ? versionLabel(run.ruleVersion) : t("tests.unknownVersion")}</InlineFact>
          </InlineFacts>
          <InlineRow>
            <CheckResultBadge result={run.result} />
            {detail && <Text color="secondary">{detail}</Text>}
          </InlineRow>
        </TightStack>
      )}
    />
  );
}

function PeekRequirementGroup({ group }: { group: RequirementGroup }) {
  return (
    <Text type="supporting">
      <Text type="supporting" color="secondary">{group.name}</Text>{" "}
      {group.codes.map((requirement, index) => (
        <Fragment key={requirement.identifier}>
          {index > 0 && ", "}
          <RequirementCode title={requirement.title}>{requirement.identifier}</RequirementCode>
        </Fragment>
      ))}
    </Text>
  );
}

/**
 * Heavy-record side peek for a shipped test (DESIGN.md 1.2, 1.3 and 1.9): lifecycle state, key
 * facts, one-sentence summary, latest runs, one link per record tab with its count, and an
 * `Open full record` link in the footer.
 */
export default function TestPeek({
  access,
  entry,
  filters,
  activeFrameworks = null,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  entry: TestCatalogEntry;
  filters: CatalogFilters;
  activeFrameworks?: ReadonlySet<string> | null;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("security-operations");
  const read = useCallback(
    (signal: AbortSignal) => readRule(access, entry.ruleId, null, signal),
    [access, entry.ruleId],
  );
  const detail = useFrameworkResource<TestRuleDetail>(read, onAccessChange);
  const loaded = detail.data?.value.entry.ruleId === entry.ruleId ? detail.data.value : undefined;
  const recentRuns = loaded ? loaded.runs.slice(0, RECENT_RUNS_LIMIT) : [];
  const runHref = useRunHref(access, onAccessChange, recentRuns.length > 0);
  const peopleJoinsStatus = useQuery({
    ...peopleJoinsQuery(access),
    enabled: entry.provider === "people_joins"
      && access.role === "operator"
      && access.workspaceId !== "demo"
      && !lacksViewCapability(access, "connectors"),
  });
  const current = entry.versions[0];
  const summary = current ? firstSentence(current.checks) : "";
  const lastComplete = lastCompleteRun(entry.scopes);
  const reviewer = access.role === "reviewer";
  const provider = providerDisplay[entry.provider];
  const { shown: shownRequirements, inactive: inactiveRequirements } = partitionRequirementGroups(
    entry.requirements,
    activeFrameworks,
    filters.framework,
  );
  const hasRequirements = shownRequirements.length > 0 || inactiveRequirements.length > 0;
  const fullRecordHref = testRecordHref(entry.ruleId, "runs", filters);
  const connects = opensSetup(access, entry);

  if (detail.status === "unavailable") {
    return (
      <PeekPanel
        title={entry.title}
        mark={{ kind: "connector", id: entry.provider }}
        size="wide"
        isOpen
        onClose={onClose}
        onPrevious={onPrevious}
        onNext={onNext}
        hasNavigation={hasNavigation}
        focusKey={entry.ruleId}
      >
        {detail.notFound ? (
          <EmptyState
            title={t("tests.notFound")}
            description={t("tests.missing")}
            headingLevel={3}
            isCompact
          />
        ) : (
          <PageFailure
            kind="denied"
            title={t("tests.testUnavailable")}
            description={t("tests.accessChanged")}
            action={<Button label={t("tests.recheckAccess")} variant="secondary" onClick={() => onAccessChange()} />}
          />
        )}
      </PeekPanel>
    );
  }

  const runsCount = loaded
    ? (loaded.nextAfter ? t("tests.moreRuns", { number: formatInlineCount(loaded.runs.length) }) : formatInlineCount(loaded.runs.length))
    : undefined;
  const mappingsCount = loaded
    ? formatInlineCount(testMappingsCount(loaded, reviewer))
    : formatInlineCount(entry.requirements.length);

  const tabs: { tab: TestTab; label: string; count?: string }[] = [
    { tab: "runs", label: t("tests.runs"), count: runsCount },
    { tab: "details", label: t("tests.details") },
    ...(loaded && loaded.settings.length > 0
      ? [{ tab: "settings" as const, label: t("tests.settings"), count: formatInlineCount(loaded.settings.length) }]
      : []),
    { tab: "mappings", label: t("tests.mappings"), count: mappingsCount },
    { tab: "versions", label: t("tests.versions"), count: formatInlineCount(entry.versions.length) },
  ];

  const settingsHref = changesSettings(access) && loaded && loaded.settings.length > 0
    ? testRecordHref(entry.ruleId, "settings", filters)
    : undefined;

  return (
    <PeekPanel
      title={entry.title}
      mark={{ kind: "connector", id: entry.provider }}
      subtitle={t("tests.providerVersion", { provider: provider.label, version: versionLabel(entry.version) })}
      status={!reviewer ? <LifecycleText kind="test" state={entry.state === "disabled" ? "disabled" : "enabled"} /> : undefined}
      size="wide"
      isOpen
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={entry.ruleId}
      footer={<Button label={t("tests.fullRecord")} variant="secondary" href={fullRecordHref} />}
    >
        <Facts placement="peek">
          {!reviewer && entry.state === "disabled" ? (
            <MetadataListItem label={t("tests.connection")}>
              <TightStack>
                <ConnectorHealthText state={entry.connectorHealth} />
                {connects && provider.setup.href !== null && (
                  <ActionLink isFlush href={provider.setup.href} label={setupActionLabel(entry)} />
                )}
              </TightStack>
            </MetadataListItem>
          ) : (
            <MetadataListItem label={t("tests.latestResult")}>
              <EntryState entry={entry} settingsHref={settingsHref} reviewer={reviewer} />
            </MetadataListItem>
          )}
          <MetadataListItem label={t("tests.lastCompleteRun")}>
            {lastComplete ? <DateText value={lastComplete} withTime /> : t("tests.noCompleteRun")}
          </MetadataListItem>
          <MetadataListItem label={t("tests.runs")}>{cadenceText(entry.cadence, reviewer)}</MetadataListItem>
          {hasRequirements && (
            <MetadataListItem label={t("tests.supports")}>
              <TightStack>
                {shownRequirements.map((group) => (
                  <PeekRequirementGroup key={group.key} group={group} />
                ))}
                {shownRequirements.length === 0 && (
                  <Text type="supporting" color="secondary">{t("tests.noActiveFramework")}</Text>
                )}
                {inactiveRequirements.length > 0 && (
                  <FoldedRows
                    label={t(shownRequirements.length > 0 ? "tests.showOther" : "tests.showInactive", {
                      count: inactiveRequirements.length, number: formatInlineCount(inactiveRequirements.length),
                    })}
                  >
                    <TightStack>
                      {inactiveRequirements.map((group) => (
                        <PeekRequirementGroup key={group.key} group={group} />
                      ))}
                    </TightStack>
                  </FoldedRows>
                )}
              </TightStack>
            </MetadataListItem>
          )}
        </Facts>
      {summary && (
        <PeekBlock title={t("vulnerabilities.summary")}>
          <Text color="secondary">{summary}</Text>
        </PeekBlock>
      )}
      <PeekBlock title={t("tests.latestRuns")}>
        {!loaded && detail.status === "loading" && (
          <RegionSkeleton label={t("tests.loadingRuns")} rows={2} />
        )}
        {!loaded && detail.status === "error" && (
          <PageFailure
            kind="load"
            title={t("tests.loadRunsError")}
            onRetry={() => void detail.load()}
          />
        )}
        {loaded && recentRuns.length === 0 && (
          entry.provider === "people_joins" ? (
            <TightStack>
              <Text color="secondary">
                {peopleJoinsStatus.data?.setupNote || t("tests.rosterSetup")}
              </Text>
              {/* A disabled test's Connection fact already links the screen. */}
              {connects && provider.setup.href !== null && entry.state !== "disabled" ? (
                <ActionLink isFlush href={provider.setup.href} label={provider.setup.label} />
              ) : (
                <ActionLink isFlush href={setupGuideHref("people_joins")} label={t("tests.setupGuide")} isExternal />
              )}
            </TightStack>
          ) : (
            <Text color="secondary">
              {reviewer
                ? t("tests.noSharedRuns")
                : entry.state === "disabled"
                  ? t("tests.waitingForProvider", { provider: provider.label })
                  : t("tests.noRunsYet")}
            </Text>
          )
        )}
        {loaded && recentRuns.length > 0 && (
          <Rows kind="log" aria-label={t("tests.latestRuns")}>
            {recentRuns.map((run) => (
              <PeekRunItem key={run.checkId} run={run} href={runHref(run.checkId)} ruleId={entry.ruleId} />
            ))}
          </Rows>
        )}
      </PeekBlock>
      <PeekBlock title={t("tests.recordSections")}>
        <Rows aria-label={t("tests.testSections")}>
          {tabs.map((item) => (
            <ListItem
              key={item.tab}
              href={testRecordHref(entry.ruleId, item.tab, filters)}
              label={item.count !== undefined ? t("tests.sectionCount", { label: item.label, number: item.count }) : item.label}
            />
          ))}
        </Rows>
      </PeekBlock>
    </PeekPanel>
  );
}
