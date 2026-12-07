import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useRunHref } from "../audit-engagements/reviewerRunLinks";
import { providerDisplay } from "../connectors/providerDisplay";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { viewForPath } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import {
  cadenceText,
  EntryState,
  firstSentence,
  lastCompleteRun,
  reasonText,
  requirementsByFramework,
  versionLabel,
} from "./display";
import { testRecordHref, type CatalogFilters, type TestTab } from "./route";
import { readRule, type TestCatalogEntry, type TestRuleDetail, type TestRun } from "./transport";

/** Matches DESIGN.md pattern 4's recent-items summary count (five recent items). */
const RECENT_RUNS_LIMIT = 5;

function opensSetup(access: WorkspaceAccess, entry: TestCatalogEntry): boolean {
  const view = viewForPath(providerDisplay[entry.provider].setup.href);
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

function PeekRunItem({ run, href }: { run: TestRun; href?: string }) {
  const text = run.pullRequest != null
    ? `Pull request #${run.pullRequest}`
    : <DateText value={run.checkedAt} withTime />;
  const label = href ? <Link href={href} hasUnderline>{text}</Link> : <Text type="body">{text}</Text>;
  return (
    <ListItem
      label={label}
      description={(
        <VStack gap={1}>
          <Text type="supporting" color="secondary" className="oc-facts-line">
            <Fact><span className="test-catalog-mono">{run.targetName}</span></Fact>
            {run.pullRequest != null && <Fact><DateText value={run.checkedAt} withTime /></Fact>}
            <Fact>{run.versionKnown ? versionLabel(run.ruleVersion) : "Unknown version"}</Fact>
          </Text>
          <HStack gap={2} vAlign="center" wrap="wrap">
            <CheckResultBadge result={run.result} />
            {run.result === "insufficient_evidence" && run.coverageReasons.length > 0 && (
              <Text type="supporting" color="secondary">{reasonText(run.coverageReasons)}</Text>
            )}
          </HStack>
        </VStack>
      )}
    />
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
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  entry: TestCatalogEntry;
  filters: CatalogFilters;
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
  const current = entry.versions[0];
  const summary = current ? firstSentence(current.checks) : "";
  const lastComplete = lastCompleteRun(entry.scopes);
  const reviewer = access.role === "reviewer";
  const provider = providerDisplay[entry.provider];
  const requirementGroups = requirementsByFramework(entry.requirements);
  const fullRecordHref = testRecordHref(entry.ruleId, "runs", filters);

  if (detail.status === "unavailable") {
    return (
      <PeekPanel
        title={entry.title}
        mark={{ kind: "connector", id: entry.provider }}
        isOpen
        onClose={onClose}
        onPrevious={onPrevious}
        onNext={onNext}
        hasNavigation={hasNavigation}
      >
        <VStack gap={4} className="test-catalog">
          <EmptyState
            title="Test unavailable"
            description="This test is not in the catalog for your workspace. Close this panel or pick another test from the list."
            headingLevel={3}
            isCompact
          />
        </VStack>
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

  return (
    <PeekPanel
      title={entry.title}
      mark={{ kind: "connector", id: entry.provider }}
      subtitle={`${provider.label} · ${versionLabel(entry.version)}`}
      isOpen
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      footer={<Link href={fullRecordHref} hasUnderline>Open full record</Link>}
    >
      <VStack gap={4} className="test-catalog">
        <LifecycleText kind="test" state={entry.state === "disabled" ? "disabled" : "enabled"} />
        <MetadataList orientation="vertical" label={{ position: "start" }}>
          {entry.state === "disabled" ? (
            <MetadataListItem label="Connection">
              <ConnectorHealthText state={entry.connectorHealth} />
            </MetadataListItem>
          ) : (
            <MetadataListItem label="Latest result">
              <EntryState entry={entry} />
            </MetadataListItem>
          )}
          <MetadataListItem label="Last complete run">
            {lastComplete ? <DateText value={lastComplete} withTime /> : "No complete run"}
          </MetadataListItem>
          <MetadataListItem label="Runs">{cadenceText(entry.cadence)}</MetadataListItem>
          <MetadataListItem label="Source">{provider.label}</MetadataListItem>
          {requirementGroups.length > 0 && (
            <MetadataListItem label="Supports">
              <VStack gap={1}>
                {requirementGroups.map((group) => (
                  <Text type="supporting" key={group.key}>
                    <Text type="supporting" color="secondary">{group.name}</Text>{" "}
                    {group.codes.map((requirement, index) => (
                      <span key={requirement.identifier}>
                        {index > 0 && ", "}
                        <span className="test-catalog-mono" title={requirement.title}>{requirement.identifier}</span>
                      </span>
                    ))}
                  </Text>
                ))}
              </VStack>
            </MetadataListItem>
          )}
        </MetadataList>
        {summary && <Text type="body" color="secondary">{summary}</Text>}
        <Divider />
        <VStack as="section" gap={2} aria-labelledby="test-peek-runs-heading">
          <Heading level={3} accessibilityLevel={2} id="test-peek-runs-heading">Latest runs</Heading>
          {!loaded && detail.status === "loading" && (
            <VStack gap={2} role="status" aria-busy="true" aria-label="Loading latest runs">
              <Skeleton height="var(--spacing-6)" />
              <Skeleton height="var(--spacing-6)" />
            </VStack>
          )}
          {!loaded && detail.status === "error" && (
            <Banner
              status="error"
              role="alert"
              title="Could not load latest runs."
              endContent={<Button label="Retry" variant="secondary" onClick={() => void detail.load()} />}
            />
          )}
          {loaded && recentRuns.length === 0 && (
            <VStack gap={1}>
              <Text type="supporting" color="secondary">
                {entry.state === "disabled"
                  ? `Runs appear here once ${provider.label} is connected and collects its first result.`
                  : "No runs yet."}
              </Text>
              {entry.state === "disabled" && opensSetup(access, entry) && (
                <Link href={provider.setup.href} hasUnderline>{provider.setup.label}</Link>
              )}
            </VStack>
          )}
          {loaded && recentRuns.length > 0 && (
            <List hasDividers edge="flush" aria-label="Latest runs">
              {recentRuns.map((run) => <PeekRunItem key={run.checkId} run={run} href={runHref(run.checkId)} />)}
            </List>
          )}
        </VStack>
        <Divider />
        <VStack as="section" gap={2} aria-labelledby="test-peek-sections-heading">
          <Heading level={3} accessibilityLevel={2} id="test-peek-sections-heading">Record sections</Heading>
          <List hasDividers edge="flush" aria-label="Test record sections">
            {tabs.map((item) => (
              <ListItem
                key={item.tab}
                label={(
                  <Link href={testRecordHref(entry.ruleId, item.tab, filters)} hasUnderline>
                    {item.count !== undefined ? `${item.label} · ${item.count}` : item.label}
                  </Link>
                )}
              />
            ))}
          </List>
        </VStack>
      </VStack>
    </PeekPanel>
  );
}
