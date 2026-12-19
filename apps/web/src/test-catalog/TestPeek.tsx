import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { useQuery } from "@tanstack/react-query";
import { Fragment, useCallback } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { connectorSettingsQueryOptions } from "../connectors/connectorSettings";
import { canOpenProviderSetup, providerDisplay } from "../connectors/providerDisplay";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { InlineFacts, PageFailure, RequirementCode } from "../ui/layout";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekBand, PeekProperties } from "../ui/overlay/ResultCard";
import { OwnerField } from "../ui/people/OwnerField";
import { StatusMark } from "../ui/status/StatusMark";
import { PeekNotFound } from "../ui/states";
import { partitionRequirementGroups } from "./activeFrameworks";
import { cadenceText, testEntryResult, versionLabel } from "./display";
import { ResultPeek } from "./ResultPeek";
import { testRecordHref, type CatalogFilters } from "./route";
import { changesSettings } from "./TestSettings";
import { changesTestOwner } from "./TestOwnerFact";
import { changeTestOwner, readRule, type TestCatalogEntry, type TestRuleDetail, type TestRuleVersion } from "./transport";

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

  const test = loaded?.entry ?? entry;
  const result = testEntryResult(test, reviewer);
  const current: TestRuleVersion & { whyItMatters?: string | null } = test.current;
  const why = current.whyItMatters?.trim();
  const canChange = changesTestOwner(access);
  const owner = test.owner?.person ?? null;
  const groups = activeFrameworks?.size ? partitionRequirementGroups(test.requirements, activeFrameworks).shown : [];
  const settingsHref = changesSettings(access) && loaded?.settings.length
    ? testRecordHref(test.ruleId, "settings", filters) : undefined;
  function reload() {
    void detail.load();
    onReload();
  }
  return (
    <PeekPanel
      title={test.title}
      mark={{ kind: "connector", id: test.provider }}
      subtitle={t("tests.providerVersion", { provider: providerDisplay[test.provider].label, version: versionLabel(test.version) })}
      status={!reviewer && test.state === "disabled" && settings.data ? <StatusMark form="badge" tone="neutral" label={t("tests.peekOff")} /> : undefined}
      size="wide"
      isOpen
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={test.ruleId}
      footer={<Button label={t("tests.fullRecord")} variant="secondary" href={testRecordHref(test.ruleId, "runs", filters)} />}
    >
      <ResultPeek access={access} entry={test} result={result ?? "not_run"} settingsHref={settingsHref} onReload={reload} />
      {why && <PeekBand title={t("tests.whyItMatters")}>{why}</PeekBand>}
      {(result === "failed" || result === "insufficient_evidence") && test.howToFix.trim() && (
        <PeekBand title={t("tests.peekHowToFix")}>{test.howToFix}</PeekBand>
      )}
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
              onSave={async (memberId) => {
                await changeTestOwner(access, test.ruleId, memberId);
                reload();
              }}
              onReload={reload}
              onAuthFailure={onAccessChange}
            />
          ),
        }] : []),
        { label: t("tests.schedule"), value: cadenceText(test.cadence, reviewer) },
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
      ]} />
      {!loaded && detail.status === "error" && (
        <PageFailure kind="load" title={t("tests.loadTestError")} onRetry={() => void detail.load()} />
      )}
    </PeekPanel>
  );
}
