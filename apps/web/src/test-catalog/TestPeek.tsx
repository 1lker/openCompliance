import { formatInlineCount } from "../i18n/securityOperations";
import { Trans, useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { Fragment, useCallback } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { setupGuide } from "../connector-coverage/display";
import { GuideLinks } from "../ui/GuideLinks";
import { providerDisplay } from "../connectors/providerDisplay";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { peopleJoinsQuery } from "../people-joins/queries";
import { connectorFixHref, SourceAction } from "../connectors/ResultSource";
import { DateText } from "../ui/DateText";
import {
  Facts,
  PageFailure,
  RequirementCode,
  TightStack,
} from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { RecordSections } from "../ui/overlay/RecordSections";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { partitionRequirementGroups, type RequirementGroup } from "./activeFrameworks";
import {
  cadenceText,
  EntryState,
  firstSentence,
  lastCompleteRun,
  setupActionLabel,
  versionLabel,
} from "./display";
import { LatestFinding } from "./LatestFinding";
import { testRecordHref, type CatalogFilters, type TestTab } from "./route";
import { changesSettings } from "./TestSettings";
import { readRule, type TestCatalogEntry, type TestRuleDetail } from "./transport";
import { ActionLink } from "../ui/layout/ActionLink";
import { PeekNotFound } from "../ui/states";

/** Distinct controls (for operators) plus mapped requirements, matching the Mappings tab count. */
export function testMappingsCount(detail: TestRuleDetail, reviewer: boolean): number {
  if (reviewer) return detail.entry.requirements.length;
  const controlIds = new Set([
    ...detail.intendedControls.map((control) => control.controlId),
    ...detail.controls.map((control) => control.controlId),
  ]);
  return controlIds.size + detail.entry.requirements.length;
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
 * facts (the frameworks it supports, active ones only), one-sentence summary, one link per record tab with its count, and an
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
  const peopleJoinsStatus = useQuery({
    ...peopleJoinsQuery(access),
    enabled: entry.provider === "people_joins"
      && access.role === "operator"
      && access.workspaceId !== "demo"
      && !lacksViewCapability(access, "connectors"),
  });
  const { current } = entry;
  const summary = firstSentence(current.checks);
  const lastComplete = lastCompleteRun(entry.scopes);
  const reviewer = access.role === "reviewer";
  const provider = providerDisplay[entry.provider];
  const { shown: shownRequirements } = partitionRequirementGroups(
    entry.requirements,
    activeFrameworks,
    filters.framework,
  );
  const fullRecordHref = testRecordHref(entry.ruleId, "runs", filters);
  const fixHref = connectorFixHref(access, entry.provider);
  const connects = Boolean(fixHref);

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
          <PeekNotFound title={t("tests.notFound")} description={t("tests.missing")} />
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
              <TightStack>
                <EntryState entry={entry} settingsHref={settingsHref} reviewer={reviewer} />
                <SourceAction
                  provider={entry.provider}
                  reasons={entry.scopes.flatMap((scope) => scope.coverage === "complete" ? [] : scope.coverageReasons)}
                  href={fixHref}
                />
                <LatestFinding access={access} entry={entry} />
              </TightStack>
            </MetadataListItem>
          )}
          <MetadataListItem label={t("tests.schedule")}>
            <TightStack>
              <Text>{cadenceText(entry.cadence, reviewer)}</Text>
              <Text type="supporting" color="secondary">
                {lastComplete
                  ? <Trans ns="security-operations" i18nKey="tests.ran" components={{ date: <DateText value={lastComplete} withTime /> }} />
                  : t("tests.noCompleteRun")}
              </Text>
            </TightStack>
          </MetadataListItem>
          {shownRequirements.length > 0 && (
            <MetadataListItem label={t("tests.supports")}>
              <TightStack>
                {shownRequirements.map((group) => (
                  <PeekRequirementGroup key={group.key} group={group} />
                ))}
              </TightStack>
            </MetadataListItem>
          )}
        </Facts>
      {summary && (
        <PeekBlock title={t("vulnerabilities.summary")}>
          <Text color="secondary">{summary}</Text>
        </PeekBlock>
      )}
      {!loaded && detail.status === "error" && (
        <PageFailure kind="load" title={t("tests.loadTestError")} onRetry={() => void detail.load()} />
      )}
      {loaded && loaded.runs.length === 0 && entry.provider === "people_joins" && (
        <PeekBlock title={t("tests.latestRuns")}>
          <TightStack>
            <Text color="secondary">
              {peopleJoinsStatus.data?.setupNote || t("tests.rosterSetup")}
            </Text>
            {/* A disabled test's Connection fact already links the screen. */}
            {connects && provider.setup.href !== null && entry.state !== "disabled" ? (
              <ActionLink isFlush href={provider.setup.href} label={provider.setup.label} />
            ) : (
              <GuideLinks isFlush guide={setupGuide("people_joins")} label={t("tests.setupGuide")} />
            )}
          </TightStack>
        </PeekBlock>
      )}
      <RecordSections
        title={t("tests.recordSections")}
        label={t("tests.testSections")}
        sections={tabs.map((item) => ({
          label: item.label,
          href: testRecordHref(entry.ruleId, item.tab, filters),
          count: item.count,
        }))}
      />
    </PeekPanel>
  );
}
