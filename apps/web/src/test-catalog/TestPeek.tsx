import { formatInlineCount } from "../i18n/securityOperations";
import { testTitle } from "../i18n/testTitles";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { Fragment, useCallback } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { connectorSettingsQueryOptions } from "../connectors/connectorSettings";
import { canOpenProviderSetup, providerDisplay } from "../connectors/providerDisplay";
import { useReadableCheck } from "../evidence/FailingFinding";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { setupGuide } from "../connector-coverage/display";
import { peopleJoinsQuery } from "../people-joins/queries";
import { GuideLinks } from "../ui/GuideLinks";
import { ActionLink } from "../ui/layout/ActionLink";
import { ListRow, RowGoEnd, Rows } from "../ui/layout/Rows";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { LifecycleText } from "../ui/status/LifecycleText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { ConnectionFact } from "./ConnectionFact";
import { LatestFinding } from "./LatestFinding";
import { InlineFacts, InlineRow, PageFailure, RequirementCode, TightStack } from "../ui/layout";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { PeekBand, PeekDetails, PeekProperties } from "../ui/overlay/ResultCard";
import { OwnerField } from "../ui/people/OwnerField";
import { StatusMark } from "../ui/status/StatusMark";
import { PeekNotFound } from "../ui/states";
import { partitionRequirementGroups } from "./activeFrameworks";
import { OpenTicketAction, TestTicketLine } from "../test-tickets/TestTicket";
import { cadenceText, firstSentence, lastCompleteRun, namesTarget, ScopeTarget, setupActionLabel, testEntryResult, versionLabel, whyItMatters, withoutUncountedResults } from "./display";
import { PeekGuidance } from "./PeekGuidance";
import { mayRunFromPeek } from "./runFromPeek";
import { ResultPeek, saysFinding } from "./ResultPeek";
import { testRecordHref, type CatalogFilters } from "./route";
import { changesSettings } from "./TestSettings";
import { changesTestOwner } from "./TestOwnerFact";
import { changeTestOwner, readRule, type TestCatalogEntry, type TestRuleDetail } from "./transport";
import { TASK_OWNER } from "../shared/ownerEligibility";

/** Distinct controls (for operators) plus mapped requirements, matching the Mappings tab count. */
export function testMappingsCount(detail: TestRuleDetail, reviewer: boolean): number {
  if (reviewer) return detail.entry.requirements.length;
  const controlIds = new Set([
    ...detail.intendedControls.map((control) => control.controlId),
    ...detail.controls.map((control) => control.controlId),
  ]);
  return controlIds.size + detail.entry.requirements.length;
}

export default function TestPeek({
  access,
  reviewer,
  entry,
  filters,
  activeFrameworks = null,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
  onAccessChange,
  onReload,
}: {
  access: WorkspaceAccess;
  reviewer: boolean;
  entry: TestCatalogEntry;
  filters: CatalogFilters;
  activeFrameworks?: ReadonlySet<string> | null;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onAccessChange: (error?: ApiError) => void;
  onReload: () => void;
}) {
  const { t } = useTranslation("security-operations");
  const read = useCallback(
    (signal: AbortSignal) => readRule(access, entry.ruleId, null, signal),
    [access, entry.ruleId],
  );
  const detail = useFrameworkResource<TestRuleDetail>(read, onAccessChange);
  const loaded = detail.data?.value.entry.ruleId === entry.ruleId ? detail.data.value : undefined;
  const test = withoutUncountedResults(loaded?.entry ?? entry);
  const single = test.state === "run" && test.scopes.length === 1 ? test.scopes[0] : undefined;
  const failedRun = useReadableCheck(access, single?.result === "failed" ? single.checkId ?? undefined : undefined);
  const peopleJoinsStatus = useQuery({
    ...peopleJoinsQuery(access),
    enabled: entry.provider === "people_joins"
      && !reviewer
      && access.workspaceId !== "demo"
      && !lacksViewCapability(access, "connectors"),
  });
  // Disabled also covers providers that have never been connected. Only an explicit switch-off gets a chip.
  const settings = useQuery({
    ...connectorSettingsQueryOptions(access, entry.provider),
    enabled: entry.state === "disabled" && access.workspaceId !== "demo" && canOpenProviderSetup(access, entry.provider),
    select: (value) => value.turnedOff,
    meta: { shellBackground: true },
  });
  if (detail.status === "unavailable") {
    return (
      <PeekPanel
        title={testTitle(entry.title)}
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

  const result = testEntryResult(test);
  const { current } = test;
  const why = whyItMatters(current);
  const canChange = changesTestOwner(access);
  const owner = test.owner?.person ?? null;
  const groups = partitionRequirementGroups(test.requirements, activeFrameworks, filters.framework).shown;
  const summary = firstSentence(current.checks);
  const lastComplete = lastCompleteRun(test.scopes);
  const provider = providerDisplay[test.provider];
  const connects = canOpenProviderSetup(access, test.provider);
  const disabled = test.state === "disabled" && (!reviewer || test.scopes.length > 0);
  const settingsHref = changesSettings(access) && loaded?.settings.length
    ? testRecordHref(test.ruleId, "settings", filters) : undefined;
  // The card above already gives a single target's result, what was found and its actions. A failure whose finding the
  // card leaves out keeps its own row, and so does a rule version this release does not know.
  const isResultSaid = single !== undefined && !single.lapsed && single.versionKnown && result === single.result
    && (result === "passed" || (result === "failed" && !(failedRun.data && !saysFinding(failedRun.data, test))));
  function reload() {
    void detail.load();
    onReload();
  }
  return (
    <PeekPanel
      title={testTitle(test.title)}
      mark={{ kind: "connector", id: test.provider }}
      subtitle={t("tests.providerVersion", { provider: provider.label, version: versionLabel(test.version) })}
      status={disabled ? (
        <InlineRow>
          <LifecycleText kind="test" state="disabled" />
          {settings.data && <StatusMark form="badge" tone="neutral" label={t("tests.peekOff")} />}
        </InlineRow>
      ) : undefined}
      size="wide"
      isOpen
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={test.ruleId}
      footer={<Button label={t("tests.fullRecord")} variant="secondary" href={testRecordHref(test.ruleId, "runs", filters)} />}
    >
      <ResultPeek access={access} entry={test} result={result ?? "not_run"} lastComplete={lastComplete} settingsHref={settingsHref} onReload={reload}
        target={isResultSaid && namesTarget(test) && <ScopeTarget scope={single} />}
        ticketAction={isResultSaid && <OpenTicketAction access={access} ruleId={test.ruleId} failing={result === "failed"} />} />
      {isResultSaid && <TestTicketLine access={access} ruleId={test.ruleId} failing={result === "failed"} />}
      {loaded && loaded.leftOut.length > 0 && (
        <PeekBlock isFramed>
          <Rows aria-label={t("applicability.leftOut")}>
            <ListRow
              title={t("applicability.leftOut")}
              href={testRecordHref(test.ruleId, "runs", filters)}
              status={<RowGoEnd count={formatInlineCount(loaded.leftOut.length)} />}
            />
          </Rows>
        </PeekBlock>
      )}
      {why && <PeekBand title={t("tests.peekWhy")}>{why}</PeekBand>}
      <PeekGuidance entry={test} result={result} mayRun={mayRunFromPeek(access, test)} />
      {current.passesWhen.trim() && (
        <PeekBand title={t("tests.passesWhen")} tip={test.resourceScope.trim() || current.checks.trim()}>
          {current.passesWhen}
        </PeekBand>
      )}
      <PeekProperties rows={[
        ...(!reviewer ? [{
          label: t("common.owner"),
          value: (
            <OwnerField
              key={test.ruleId}
              access={access}
              owner={owner}
              canChange={canChange}
              emptyAction={t("tests.peekSetOwner")}
              eligible={TASK_OWNER}
              onSave={async (memberId) => {
                await changeTestOwner(access, test.ruleId, memberId);
                reload();
              }}
              onReload={reload}
              onAuthFailure={onAccessChange}
            />
          ),
        }] : []),
        {
          label: t("tests.schedule"),
          value: (
            <TightStack>
              <Text>{cadenceText(test.cadence, reviewer)}</Text>
              {!lastComplete && <Text type="supporting" color="secondary">{t("tests.noCompleteRun")}</Text>}
            </TightStack>
          ),
        },
        ...(groups.length ? [{
          label: t("tests.supports"),
          value: <InlineFacts items={groups.map((group) => (
            <Fragment key={group.key}>{group.name} {group.codes.map((requirement, index) => (
              <Fragment key={requirement.identifier}>
                {index > 0 && ", "}
                <RequirementCode title={requirement.title}>{requirement.identifier}</RequirementCode>
              </Fragment>
            ))}</Fragment>
          ))} />,
        }] : []),
        ...(disabled ? [{
          label: t("tests.connection"),
          stacked: true,
          value: (
            <ConnectionFact state={test.connectorHealth} since={detail.data?.value.sourceDisconnectedAt}
              action={connects && provider.setup.href !== null && (
                <ActionLink isFlush href={provider.setup.href} label={setupActionLabel(test)} />
              )} />
          ),
        }] : []),
        // A reviewer keeps the results shared with them in view beside the lost connection.
        ...(!isResultSaid && (!disabled || reviewer) ? [{
          label: t("tests.latestResult"),
          status: single && result && <CheckResultBadge result={single.result} />,
          stacked: true,
          value: (
            <LatestFinding
              access={access}
              entry={test}
              reviewer={reviewer}
              singleResultInHeading={!!single}
              settingsHref={settingsHref}
            />
          ),
        }] : []),
      ]} />
      {summary && (
        <PeekDetails title={t("vulnerabilities.summary")}>
          <Text color="secondary">{summary}</Text>
        </PeekDetails>
      )}
      {!loaded && detail.status === "error" && (
        <PageFailure kind="load" title={t("tests.loadTestError")} onRetry={() => void detail.load()} />
      )}
      {loaded && loaded.runs.length === 0 && test.provider === "people_joins" && (
        <PeekBlock title={t("tests.latestRuns")}>
          <TightStack>
            <Text color="secondary">
              {peopleJoinsStatus.data?.setupNote || t("tests.rosterSetup")}
            </Text>
            {/* A disabled test's Connection fact already links the screen. */}
            {connects && provider.setup.href !== null && test.state !== "disabled" ? (
              <ActionLink isFlush href={provider.setup.href} label={provider.setup.label} />
            ) : (
              <GuideLinks isFlush guide={setupGuide("people_joins")} label={t("tests.setupGuide")} />
            )}
          </TightStack>
        </PeekBlock>
      )}
      {loaded && loaded.settings.length > 0 && (
        <PeekBlock isFramed>
          <Rows aria-label={t("tests.testSections")}>
            <ListRow
              title={t("tests.settings")}
              href={testRecordHref(test.ruleId, "settings", filters)}
              status={<RowGoEnd count={formatInlineCount(loaded.settings.length)} />}
            />
          </Rows>
        </PeekBlock>
      )}
    </PeekPanel>
  );
}
