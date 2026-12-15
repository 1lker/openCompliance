import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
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
import { ContentStack, Facts, InlineFact, InlineFacts, InlineRow, MachineText, PageFailure, RequirementCode, Rows, TightStack } from "../ui/layout";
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

/** Matches DESIGN.md pattern 4's recent-items summary count (five recent items). */
const RECENT_RUNS_LIMIT = 5;

const PEOPLE_JOINS_SETUP_FALLBACK = "Connect an HR system on Connectors, upload screening or training records, and run the people-joins checks.";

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
  const text = run.pullRequest != null
    ? `Pull request #${run.pullRequest}`
    : <DateText value={run.checkedAt} withTime />;
  const label = href ? <Link href={href} hasUnderline>{text}</Link> : <Text>{text}</Text>;
  const detail = runInsufficientReason(run, ruleId);
  return (
    <ListItem
      label={label}
      description={(
        <TightStack>
          <InlineFacts>
            <InlineFact><MachineText as="span" type="supporting">{run.targetName}</MachineText></InlineFact>
            {run.pullRequest != null && <InlineFact><DateText value={run.checkedAt} withTime /></InlineFact>}
            <InlineFact>{run.versionKnown ? versionLabel(run.ruleVersion) : "Unknown version"}</InlineFact>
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
            title="Test not found"
            description="It may not exist in this workspace, or it may not be shared with you."
            headingLevel={3}
            isCompact
          />
        ) : (
          <PageFailure
            kind="denied"
            title="Test unavailable"
            description="Your access to this workspace changed while this page was open."
            action={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
          />
        )}
      </PeekPanel>
    );
  }

  const runsCount = loaded
    ? (loaded.nextAfter ? `${loaded.runs.length}+` : String(loaded.runs.length))
    : undefined;
  const mappingsCount = loaded
    ? String(testMappingsCount(loaded, reviewer))
    : String(entry.requirements.length);

  const tabs: { tab: TestTab; label: string; count?: string }[] = [
    { tab: "runs", label: "Runs", count: runsCount },
    { tab: "details", label: "Details" },
    ...(loaded && loaded.settings.length > 0
      ? [{ tab: "settings" as const, label: "Settings", count: String(loaded.settings.length) }]
      : []),
    { tab: "mappings", label: "Mappings", count: mappingsCount },
    { tab: "versions", label: "Versions", count: String(entry.versions.length) },
  ];

  const settingsHref = changesSettings(access) && loaded && loaded.settings.length > 0
    ? testRecordHref(entry.ruleId, "settings", filters)
    : undefined;

  return (
    <PeekPanel
      title={entry.title}
      mark={{ kind: "connector", id: entry.provider }}
      subtitle={`${provider.label} · ${versionLabel(entry.version)}`}
      size="wide"
      isOpen
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={entry.ruleId}
      footer={<Button label="Open full record" variant="secondary" href={fullRecordHref} />}
    >
      <ContentStack>
        {!reviewer && <LifecycleText kind="test" state={entry.state === "disabled" ? "disabled" : "enabled"} />}
        <Facts placement="peek">
          {!reviewer && entry.state === "disabled" ? (
            <MetadataListItem label="Connection">
              <TightStack>
                <ConnectorHealthText state={entry.connectorHealth} />
                {connects && provider.setup.href !== null && (
                  <Link href={provider.setup.href} hasUnderline>{setupActionLabel(entry)}</Link>
                )}
              </TightStack>
            </MetadataListItem>
          ) : (
            <MetadataListItem label="Latest result">
              <EntryState entry={entry} settingsHref={settingsHref} reviewer={reviewer} />
            </MetadataListItem>
          )}
          <MetadataListItem label="Last complete run">
            {lastComplete ? <DateText value={lastComplete} withTime /> : "No complete run"}
          </MetadataListItem>
          <MetadataListItem label="Runs">{cadenceText(entry.cadence, reviewer)}</MetadataListItem>
          {hasRequirements && (
            <MetadataListItem label="Supports">
              <TightStack>
                {shownRequirements.map((group) => (
                  <PeekRequirementGroup key={group.key} group={group} />
                ))}
                {shownRequirements.length === 0 && (
                  <Text type="supporting" color="secondary">No active framework</Text>
                )}
                {inactiveRequirements.length > 0 && (
                  <Collapsible
                    defaultIsOpen={false}
                    trigger={(
                      <Text as="span" type="supporting" color="secondary">
                        {shownRequirements.length > 0
                          ? `Show ${inactiveRequirements.length} other ${inactiveRequirements.length === 1 ? "framework" : "frameworks"}`
                          : `Show ${inactiveRequirements.length} inactive ${inactiveRequirements.length === 1 ? "framework" : "frameworks"}`}
                      </Text>
                    )}
                  >
                    <TightStack>
                      {inactiveRequirements.map((group) => (
                        <PeekRequirementGroup key={group.key} group={group} />
                      ))}
                    </TightStack>
                  </Collapsible>
                )}
              </TightStack>
            </MetadataListItem>
          )}
        </Facts>
        {summary && <Text color="secondary">{summary}</Text>}
      </ContentStack>
      <PeekBlock title="Latest runs">
        {!loaded && detail.status === "loading" && (
          <RegionSkeleton label="Loading latest runs" rows={2} />
        )}
        {!loaded && detail.status === "error" && (
          <PageFailure
            kind="load"
            title="Could not load latest runs."
            onRetry={() => void detail.load()}
          />
        )}
        {loaded && recentRuns.length === 0 && (
          entry.provider === "people_joins" ? (
            <TightStack>
              <Text color="secondary">
                {peopleJoinsStatus.data?.setupNote || PEOPLE_JOINS_SETUP_FALLBACK}
              </Text>
              {/* A disabled test's Connection fact already links the screen. */}
              {connects && provider.setup.href !== null && entry.state !== "disabled" ? (
                <Link href={provider.setup.href} hasUnderline>{provider.setup.label}</Link>
              ) : (
                <Link href={setupGuideHref("people_joins")} isExternalLink hasUnderline>Open setup guide</Link>
              )}
            </TightStack>
          ) : (
            <Text color="secondary">
              {reviewer
                ? "No runs of this test are included in your audit engagement."
                : entry.state === "disabled"
                  ? `Runs appear here once ${provider.label} is connected and collects its first result.`
                  : "No runs yet."}
            </Text>
          )
        )}
        {loaded && recentRuns.length > 0 && (
          <Rows kind="log" aria-label="Latest runs">
            {recentRuns.map((run) => (
              <PeekRunItem key={run.checkId} run={run} href={runHref(run.checkId)} ruleId={entry.ruleId} />
            ))}
          </Rows>
        )}
      </PeekBlock>
      <PeekBlock title="Record sections">
        <Rows aria-label="Test record sections">
          {tabs.map((item) => (
            <ListItem
              key={item.tab}
              href={testRecordHref(entry.ruleId, item.tab, filters)}
              label={item.count !== undefined ? `${item.label} · ${item.count}` : item.label}
            />
          ))}
        </Rows>
      </PeekBlock>
    </PeekPanel>
  );
}
