import { overflowLabels, formatCount } from "../i18n/incidents-actions-registers";
import { testTitle } from "../i18n/testTitles";
import { Trans, useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Fragment, useCallback, useEffect, useMemo, useRef } from "react";
import { controlRecordHref } from "../controls/links";
import { packHref } from "../framework-packs/pack-display";
import { policyRecordHref } from "../policies/policyRoute";
import { formatLevelPair } from "./labels";
import { riskRecordHref } from "../risk-register/route";
import { workspaceHref } from "../routes/paths";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  ContentStack,
  DividerRows,
  EmptyState,
  Facts,
  FilterBar,
  FilterFooter,
  NarrowFilters,
  InlineFact,
  InlineFacts,
  ItemLines,
  Region,
  RegisterTable,
  RequirementCode,
  TightStack,
} from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { DueText } from "../ui/status/DueText";
import { EvidenceItemStateText } from "../ui/status/EvidenceItemStateText";
import { StatusMark } from "../ui/status/StatusMark";
import { RegisterLifecycle } from "../i18n/RegisterLifecycle";
import { WrittenText } from "../ui/WrittenText";
import { traceGapLabel } from "./labels";
import { ISO27001_PACK_KEY, iso27001Href, type Iso27001NavigateOptions, type Iso27001Route } from "./route";
import type { TraceabilityRow } from "./transport";
import { documentName } from "../shared/documentName";

function totalEvidenceNodes(row: TraceabilityRow): number {
  let count = 0;
  for (const ctrl of row.controls) {
    count += ctrl.evidence.requiredItems.length
      + ctrl.evidence.checks.length
      + ctrl.evidence.documents.length
      + ctrl.evidence.manualEvidence.length;
  }
  return count;
}

function uniqueAnnexACodes(row: TraceabilityRow): string[] {
  const seen = new Set<string>();
  const labels: string[] = [];
  for (const ctrl of row.controls) {
    for (const ref of ctrl.annexACodes) {
      const label = `${ref.code} (${ref.edition})`;
      if (!seen.has(label)) {
        seen.add(label);
        labels.push(label);
      }
    }
  }
  return labels;
}

function totalInForcePolicies(row: TraceabilityRow): number {
  const seen = new Set<string>();
  for (const ctrl of row.controls) {
    for (const policy of ctrl.inForcePolicies) {
      seen.add(`${policy.policyId}:${policy.revision}`);
    }
  }
  return seen.size;
}

export default function TraceabilitySection({
  rows,
  route,
  onNavigate,
}: {
  rows: readonly TraceabilityRow[];
  route: Iso27001Route;
  onNavigate: (next: Partial<Iso27001Route>, options?: Iso27001NavigateOptions) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const rowTriggerRefs = useRef<Map<string, HTMLElement>>(new Map());
  const traceFocusFallbackRef = useRef<HTMLElement | null>(null);
  const selectedRow = useMemo(
    () => (route.risk ? rows.find((row) => row.riskId === route.risk) ?? null : null),
    [route.risk, rows],
  );

  useEffect(() => {
    if (selectedRow) {
      traceFocusFallbackRef.current =
        rowTriggerRefs.current.get(selectedRow.riskId)
        ?? document.getElementById("iso27001-traceability-heading");
    } else if (!traceFocusFallbackRef.current?.isConnected) {
      traceFocusFallbackRef.current = document.getElementById("iso27001-traceability-heading");
    }
  }, [selectedRow]);

  function registerRowTrigger(riskId: string) {
    return (node: HTMLElement | null) => {
      if (node) rowTriggerRefs.current.set(riskId, node);
      else rowTriggerRefs.current.delete(riskId);
    };
  }

  const commitQuery = useCallback((nextQ: string) => {
    onNavigate({ section: "traceability", q: nextQ || null }, true);
  }, [onNavigate]);
  const searchField = useDebouncedSearch(route.q ?? "", commitQuery);
  const breaksOnly = route.state === "breaks";
  function clearFilters() {
    searchField.reset("");
    onNavigate({ section: "traceability", q: null, state: null }, true);
  }

  const filteredRows = useMemo(() => {
    const needle = searchField.draft.trim().toLowerCase();
    return rows.filter((row) => {
      if (breaksOnly && row.traceGaps.length === 0) return false;
      if (!needle) return true;
      const controlsText = row.controls.map((c) => `${c.controlTitle} ${c.annexACodes.map((a) => a.code).join(" ")}`).join(" ");
      const gapsText = row.traceGaps.map(traceGapLabel).join(" ");
      return `${row.riskTitle} ${controlsText} ${gapsText}`.toLowerCase().includes(needle);
    });
  }, [breaksOnly, rows, searchField.draft]);
  const narrow = useIsNarrow();
  const mode = (
    <SegmentedControl
      label={t("traceabilityFilter")}
      value={breaksOnly ? "breaks" : "all"}
      onChange={(value) => {
        const q = searchField.takeCommittedDraft();
        onNavigate({ section: "traceability", state: value === "breaks" ? "breaks" : null, q: q || null }, true);
      }}
    >
      <SegmentedControlItem value="all" label={t("all")} />
      <SegmentedControlItem value="breaks" label={t("withBreaks")} />
    </SegmentedControl>
  );
  const hasFilters = Boolean(breaksOnly || searchField.draft.trim());

  const openRiskPeek = (row: TraceabilityRow, target: HTMLElement) => {
    target.focus();
    traceFocusFallbackRef.current = target;
    onNavigate({ section: "traceability", risk: row.riskId }, { replace: route.risk !== null });
  };

  const columns: TableColumn<TraceabilityRow>[] = [
    {
      key: "risk",
      header: t("riskLabel"),
      width: proportional(2.2, { minWidth: 0 }),
      renderCell: (row) => (
        <ItemLines
          lead={(
            <Link
              ref={registerRowTrigger(row.riskId)}
              href={iso27001Href({ ...route, section: "traceability", risk: row.riskId })}
              color="inherit"
              aria-current={route.risk === row.riskId ? "true" : undefined}
              onClick={(event) => {
                if (!isPlainLinkClick(event)) return;
                event.preventDefault();
                openRiskPeek(row, event.currentTarget);
              }}
            >
              {row.riskTitle}
            </Link>
          )}
          supporting={(
            <TightStack>
              <Text type="supporting" color="secondary">
                {t("inherentValue", { rating: formatLevelPair(row.inherentLikelihood, row.inherentImpact) ?? t("notAssessed") })}
              </Text>
              <Text type="supporting" color="secondary">
                {t("residualValue", { rating: formatLevelPair(row.residualLikelihood, row.residualImpact) ?? t("notAssessed") })}
              </Text>
            </TightStack>
          )}
        />
      ),
    },
    {
      key: "controls",
      header: t("controlsAnnexA"),
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: (row) => {
        const codes = uniqueAnnexACodes(row);
        return (
          <ItemLines
            lead={t("controlCount", { count: row.controls.length, length: formatCount(row.controls.length) })}
            supporting={codes.length > 0 ? codes.slice(0, 4).join(", ") + (codes.length > 4 ? ` +${codes.length - 4}` : "") : t("noAnnexACitation")}
          />
        );
      },
    },
    {
      key: "policies",
      header: t("policies"),
      width: pixel(112),
      renderCell: (row) => {
        const count = totalInForcePolicies(row);
        return (
          <Text hasTabularNumbers color={count === 0 ? "secondary" : undefined}>
            {t("policy", { count: count, total: formatCount(count) })}
          </Text>
        );
      },
    },
    {
      key: "evidence",
      header: t("evidence"),
      width: proportional(1.2, { minWidth: 0 }),
      renderCell: (row) => {
        const evCount = totalEvidenceNodes(row);
        const overdueItems = row.treatmentItems.filter((item) => item.overdue).length;
        return (
          <TightStack>
            <Text hasTabularNumbers>
              {t("evidenceRecord", { count: evCount, evCount: formatCount(evCount) })}
            </Text>
            {row.treatmentItems.length > 0 && (
              <Text type="supporting" color="secondary" hasTabularNumbers>
                {t("planItem", { count: row.treatmentItems.length, length: formatCount(row.treatmentItems.length) })}
              </Text>
            )}
            {overdueItems > 0 && (
              <Text type="supporting" color="secondary" hasTabularNumbers>
                {t("overdueTotal", { total: formatCount(overdueItems) })}</Text>
            )}
          </TightStack>
        );
      },
    },
    {
      key: "gaps",
      header: t("traceBreaks"),
      width: proportional(1.8, { minWidth: 0 }),
      renderCell: (row) => (
        row.traceGaps.length === 0 ? (
          <Text color="secondary">{t("noBreakDetected")}</Text>
        ) : (
          <TightStack>
            {row.traceGaps.map((code) => (
              <StatusMark key={code} form="attention" label={traceGapLabel(code)} />
            ))}
          </TightStack>
        )
      ),
    },
  ];

  const narrowColumns: TableColumn<TraceabilityRow>[] = [
    {
      key: "risk",
      header: t("riskLabel"),
      renderCell: (row) => {
        const policyCount = totalInForcePolicies(row);
        return (
          <ItemLines
            lead={(
              <Link
                ref={registerRowTrigger(row.riskId)}
                href={iso27001Href({ ...route, section: "traceability", risk: row.riskId })}
                color="inherit"
                aria-current={route.risk === row.riskId ? "true" : undefined}
                onClick={(event) => {
                  if (!isPlainLinkClick(event)) return;
                  event.preventDefault();
                  event.currentTarget.focus();
                  traceFocusFallbackRef.current = event.currentTarget;
                  onNavigate({ section: "traceability", risk: row.riskId }, { replace: route.risk !== null });
                }}
              >
                {row.riskTitle}
              </Link>
            )}
            supporting={(
              <InlineFacts>
                <InlineFact>{t("controlCount", { count: row.controls.length, length: formatCount(row.controls.length) })}</InlineFact>
                <InlineFact>{t("linkedPolicyCount", { count: policyCount, policyCount: formatCount(policyCount) })}</InlineFact>
                <InlineFact>{t("evidenceTotal", { total: formatCount(totalEvidenceNodes(row)) })}</InlineFact>
              </InlineFacts>
            )}
            body={row.traceGaps.length > 0 ? (
              <TightStack>
                {row.traceGaps.map((code) => (
                  <StatusMark key={code} form="attention" label={traceGapLabel(code)} size="supporting" />
                ))}
              </TightStack>
            ) : undefined}
          />
        );
      },
    },
  ];

  return (
    <>
      <Region
        title={t("treatmentToEvidenceChains")}
        headingId="iso27001-traceability-heading"
        isFocusTarget
        actions={(
          <Button
            label={t("openRiskRegister")}
            variant="secondary"
            href={workspaceHref("risk-register")}
          />
        )}
      >
        {rows.length > 0 && (
          <FilterBar foldOnNarrow overflowLabels={overflowLabels}
            label={t("filterTraceabilityChains")}
            extraFilters={breaksOnly ? [{
              key: "breaks", facet: t("traceabilityFilter"), value: t("withBreaks"),
              clear: () => onNavigate({ section: "traceability", state: null, q: searchField.takeCommittedDraft() || null }, true),
            }] : undefined}
            count={filteredRows.length === rows.length
              ? t("riskCount", { count: rows.length, length: formatCount(rows.length) })
              : t("ofRisk", { count: rows.length, length: formatCount(filteredRows.length), length2: formatCount(rows.length) })}
          >
            <TextInput
              label={t("searchTraceability")}
              isLabelHidden
              placeholder={t("searchRisks")}
              type="search"
              startIcon="search"
              hasClear
              value={searchField.draft}
              onChange={searchField.onChange}
              onKeyDown={searchField.onKeyDown}
            />
            {narrow ? <NarrowFilters activeCount={breaksOnly ? 1 : 0}>{mode}</NarrowFilters> : mode}
          </FilterBar>
        )}
        <RegisterTable<TraceabilityRow>
          kind="records"
          aria-label={t("treatmentToEvidenceTraceability")}
          data={filteredRows}
          idKey="riskId"
          columns={columns}
          narrowColumns={narrowColumns}
          emptyState={hasFilters ? (
            <EmptyState
              variant="no-results"
              placement="region"
              action={(
                <Button
                  label={t("clearFilters")}
                  variant="secondary"
                  onClick={clearFilters}
                />
              )}
            >
              {t("noRisksMatchTheCurrentFilter")}</EmptyState>
          ) : (
            <EmptyState
              variant="first-use"
              placement="region"
              hint={t("recordARiskWithTreatmentOptionReduce")}
              action={(
                <Button
                  label={t("openRiskRegister")}
                  variant="secondary"
                  href={workspaceHref("risk-register")}
                />
              )}
            >
              {t("noReduceMitigateRisksRecordedYet")}</EmptyState>
          )}
        />
        <FilterFooter total={rows.length} matching={filteredRows.length} onClear={filteredRows.length ? clearFilters : undefined} />
      </Region>

      <OverlayPresence value={selectedRow}>
        {(activeRow) => (
          <InfoDrawer
            key={activeRow.riskId}
            isOpen
            onClose={() => onNavigate({ section: "traceability", risk: null }, { unwindPeek: true })}
            returnFocusFallbackRef={traceFocusFallbackRef}
            wholeTimes
            title={activeRow.riskTitle}
            subtitle={t("riskRevisionReduceMitigate", { riskRevision: formatCount(activeRow.riskRevision) })}
            footer={(
              <Button
                label={t("openRiskRecord")}
                variant="secondary"
                href={riskRecordHref(activeRow.riskId)}
              />
            )}
          >
            <PeekBlock title={t("riskAndTreatment")}>
              <Facts placement="stack">
                <MetadataListItem label={t("inherentRating")}>
                  <Text>{formatLevelPair(activeRow.inherentLikelihood, activeRow.inherentImpact) ?? t("notAssessed")}</Text>
                </MetadataListItem>
                <MetadataListItem label={t("residualRating")}>
                  <Text>{formatLevelPair(activeRow.residualLikelihood, activeRow.residualImpact) ?? t("notAssessed")}</Text>
                </MetadataListItem>
                {activeRow.treatmentRationale && (
                  <MetadataListItem label={t("treatmentRationale")}>
                    <WrittenText>{activeRow.treatmentRationale}</WrittenText>
                  </MetadataListItem>
                )}
                <MetadataListItem label={t("traceBreaks")}>
                  {activeRow.traceGaps.length === 0 ? (
                    <Text color="secondary">{t("noBreakDetected")}</Text>
                  ) : (
                    <TightStack>
                      {activeRow.traceGaps.map((code) => (
                        <StatusMark key={code} form="attention" label={traceGapLabel(code)} />
                      ))}
                    </TightStack>
                  )}
                </MetadataListItem>
              </Facts>
            </PeekBlock>

            <PeekBlock title={t("treatmentCount", { length: formatCount(activeRow.treatmentItems.length) })}>
              {activeRow.treatmentItems.length === 0 ? (
                <Text color="secondary">{t("noTreatmentPlanItemsRecordedOnThis")}</Text>
              ) : (
                <DividerRows aria-label={t("treatmentPlanItems")}>
                  {activeRow.treatmentItems.map((item) => (
                    <ItemLines
                      key={item.id}
                      lead={item.title}
                      supporting={(
                        <InlineFacts>
                          <InlineFact>
                            <RegisterLifecycle kind="treatment_item" state={item.status} size="supporting" />
                          </InlineFact>
                          <InlineFact>
                            <Person person={item.owner} inline size="supporting" />
                          </InlineFact>
                          <InlineFact>
                            <DueText
                              date={item.dueOn}
                              state={item.status === "completed" ? "none" : item.overdue ? "overdue" : "due_soon"}
                              size="supporting"
                            />
                          </InlineFact>
                        </InlineFacts>
                      )}
                    />
                  ))}
                </DividerRows>
              )}
            </PeekBlock>

            <PeekBlock title={t("linkedControlCount", { length: formatCount(activeRow.controls.length) })}>
              {activeRow.controls.length === 0 ? (
                <Text color="secondary">{t("noControlsAreCurrentlyLinkedToThis")}</Text>
              ) : (
                <DividerRows aria-label={t("linkedControlsInTraceabilityChain")}>
                  {activeRow.controls.map((ctrl) => (
                    <ContentStack key={ctrl.controlId}>
                      <ItemLines
                        lead={(
                          <Link href={controlRecordHref(ctrl.controlId, { revision: ctrl.controlRevision })} color="inherit">
                            {ctrl.controlTitle}
                          </Link>
                        )}
                        supporting={(
                          <InlineFacts>
                            <InlineFact>{t("linkedControlRevision", { controlRevision: formatCount(ctrl.controlRevision) })}</InlineFact>
                            {ctrl.owner && <InlineFact><Person person={ctrl.owner} inline size="supporting" /></InlineFact>}
                            <InlineFact>{ctrl.evidenceDefined ? t("evidenceDefined") : t("evidenceNotDefined")}</InlineFact>
                          </InlineFacts>
                        )}
                      />

                      <Facts placement="stack">
                        <MetadataListItem label={t("annexAReferences")}>
                          {ctrl.annexACodes.length === 0 ? (
                            <Text color="secondary">{t("noAnnexAReferenceLinked")}</Text>
                          ) : (
                            <TightStack>
                              {ctrl.annexACodes.map((ref) => (
                                <InlineFacts
                                  key={`${ref.edition}:${ref.code}`}
                                  tone="body"
                                  items={[
                                    ref.edition === "2022" ? (
                                      <Link key="code" href={packHref(ISO27001_PACK_KEY, ref.code)} color="inherit">
                                        <RequirementCode>{ref.code}</RequirementCode> {t("iso270012")}{ref.edition})
                                      </Link>
                                    ) : (
                                      <Text key="code" as="span">
                                        <RequirementCode>{ref.code}</RequirementCode> {t("iso270012")}{ref.edition})
                                      </Text>
                                    ),
                                    <Text key="source" as="span" type="supporting" color="secondary">
                                      {ref.source === "pack" ? t("packMapping") : t("controlCitation")}
                                    </Text>,
                                  ]}
                                />
                              ))}
                            </TightStack>
                          )}
                        </MetadataListItem>

                        <MetadataListItem label={t("inForcePolicies")}>
                          {ctrl.inForcePolicies.length === 0 ? (
                            <Text color="secondary">{t("noInForcePolicyLinked")}</Text>
                          ) : (
                            <TightStack>
                              {ctrl.inForcePolicies.map((policy) => (
                                <ItemLines
                                  key={`${policy.policyId}:${policy.revision}`}
                                  lead={(
                                    <Link href={policyRecordHref(policy.policyId)} color="inherit">
                                      {policy.title}
                                    </Link>
                                  )}
                                  supporting={(
                                    <InlineFacts
                                      items={[
                                        t("revisionNumberLabel", { revision: formatCount(policy.revision) }),
                                        <Fragment key="effective"><Trans ns="incidents-actions-registers" i18nKey="effectiveDate" components={{ date: <DateText value={policy.effectiveFrom} /> }} /></Fragment>,
                                      ]}
                                    />
                                  )}
                                />
                              ))}
                            </TightStack>
                          )}
                        </MetadataListItem>

                        {ctrl.evidence.requiredItems.length > 0 && (
                          <MetadataListItem label={t("requiredEvidenceItems")}>
                            <TightStack>
                              {ctrl.evidence.requiredItems.map((item) => (
                                <ItemLines
                                  key={item.id}
                                  lead={(
                                    <Link href={controlRecordHref(ctrl.controlId, { tab: "evidence" })} color="inherit">
                                      {item.name}
                                    </Link>
                                  )}
                                  supporting={(
                                    <EvidenceItemStateText
                                      state={item.state}
                                      required
                                      evidenceOn={null}
                                      dueOn={null}
                                      size="supporting"
                                    />
                                  )}
                                />
                              ))}
                            </TightStack>
                          </MetadataListItem>
                        )}

                        {ctrl.evidence.checks.length > 0 && (
                          <MetadataListItem label={t("pinnedChecks")}>
                            <TightStack>
                              {ctrl.evidence.checks.map((chk) => (
                                <ItemLines
                                  key={chk.checkId}
                                  lead={(
                                    <Link href={workspaceHref("evidence", { check: chk.checkId })} color="inherit">
                                      {testTitle(chk.title)}
                                    </Link>
                                  )}
                                  supporting={(
                                    <InlineFacts>
                                      <InlineFact>
                                        <CheckResultBadge result={chk.result} size="supporting" />
                                      </InlineFact>
                                      <InlineFact>
                                        <DateText value={chk.checkedAt} withTime />
                                      </InlineFact>
                                    </InlineFacts>
                                  )}
                                />
                              ))}
                            </TightStack>
                          </MetadataListItem>
                        )}

                        {ctrl.evidence.documents.length > 0 && (
                          <MetadataListItem label={t("pinnedDocuments")}>
                            <TightStack>
                              {ctrl.evidence.documents.map((doc) => (
                                <ItemLines
                                  key={`${doc.documentId}:${doc.version}`}
                                  lead={(
                                    <Link
                                      href={workspaceHref("evidence", { section: "documents", document: doc.documentId })}
                                      color="inherit"
                                    >
                                      {documentName(doc.title)}
                                    </Link>
                                  )}
                                  supporting={(
                                    <InlineFacts
                                      items={[
                                        t("versionNumber", { version: doc.version }),
                                        <Fragment key="dated"><Trans ns="incidents-actions-registers" i18nKey="dated" components={{ date: <DateText value={doc.evidenceOn} /> }} /></Fragment>,
                                      ]}
                                    />
                                  )}
                                />
                              ))}
                            </TightStack>
                          </MetadataListItem>
                        )}

                        {ctrl.evidence.manualEvidence.length > 0 && (
                          <MetadataListItem label={t("manualEvidence")}>
                            <TightStack>
                              {ctrl.evidence.manualEvidence.map((item) => (
                                <ItemLines
                                  key={item.id}
                                  lead={(
                                    <Link href={controlRecordHref(item.controlId, { tab: "evidence" })} color="inherit">
                                      {item.title}
                                    </Link>
                                  )}
                                  supporting={(
                                    <Text type="supporting" color="secondary"><Trans ns="incidents-actions-registers" i18nKey="dated" components={{ date: <DateText value={item.evidenceOn} /> }} /></Text>
                                  )}
                                />
                              ))}
                            </TightStack>
                          </MetadataListItem>
                        )}

                        {ctrl.evidence.requiredItems.length === 0
                          && ctrl.evidence.checks.length === 0
                          && ctrl.evidence.documents.length === 0
                          && ctrl.evidence.manualEvidence.length === 0 && (
                            <MetadataListItem label={t("evidence")}>
                              <Text color="secondary">{t("noEvidenceLinked")}</Text>
                            </MetadataListItem>
                        )}
                      </Facts>
                    </ContentStack>
                  ))}
                </DividerRows>
              )}
            </PeekBlock>
          </InfoDrawer>
        )}
      </OverlayPresence>
    </>
  );
}
