import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useMemo, useRef } from "react";
import { controlRecordHref } from "../controls/links";
import { packHref } from "../framework-packs/pack-display";
import { policyRecordHref } from "../policies/policyRoute";
import { formatRatingPair } from "../risk-register/riskStatus";
import { riskRecordHref } from "../risk-register/route";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  ContentStack,
  DividerRows,
  Facts,
  FilterBar,
  InlineFact,
  InlineFacts,
  ItemLines,
  MachineText,
  Region,
  RegisterTable,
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
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { traceGapLabel } from "./labels";
import { ISO27001_PACK_KEY, iso27001Href, type Iso27001NavigateOptions, type Iso27001Route } from "./route";
import type { TraceabilityRow } from "./transport";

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
  const hasFilters = Boolean(breaksOnly || searchField.draft.trim());

  const openRiskPeek = (row: TraceabilityRow, target: HTMLElement) => {
    target.focus();
    traceFocusFallbackRef.current = target;
    onNavigate({ section: "traceability", risk: row.riskId }, { replace: route.risk !== null });
  };

  const columns: TableColumn<TraceabilityRow>[] = [
    {
      key: "risk",
      header: "Risk",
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
                Inherent: {formatRatingPair(row.inherentLikelihood, row.inherentImpact) ?? "Not assessed"}
              </Text>
              <Text type="supporting" color="secondary">
                Residual: {formatRatingPair(row.residualLikelihood, row.residualImpact) ?? "Not assessed"}
              </Text>
            </TightStack>
          )}
        />
      ),
    },
    {
      key: "controls",
      header: "Controls & Annex A",
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: (row) => {
        const codes = uniqueAnnexACodes(row);
        return (
          <ItemLines
            lead={`${row.controls.length} ${row.controls.length === 1 ? "control" : "controls"}`}
            supporting={codes.length > 0 ? codes.slice(0, 4).join(", ") + (codes.length > 4 ? ` +${codes.length - 4}` : "") : "No Annex A citation"}
          />
        );
      },
    },
    {
      key: "policies",
      header: "Policies",
      width: pixel(88),
      renderCell: (row) => {
        const count = totalInForcePolicies(row);
        return (
          <Text hasTabularNumbers color={count === 0 ? "secondary" : undefined}>
            {count === 0 ? "None" : `${count} ${count === 1 ? "policy" : "policies"}`}
          </Text>
        );
      },
    },
    {
      key: "evidence",
      header: "Evidence",
      width: proportional(1.2, { minWidth: 0 }),
      renderCell: (row) => {
        const evCount = totalEvidenceNodes(row);
        const overdueItems = row.treatmentItems.filter((item) => item.overdue).length;
        return (
          <TightStack>
            <Text hasTabularNumbers>
              {evCount} evidence {evCount === 1 ? "record" : "records"}
            </Text>
            {row.treatmentItems.length > 0 && (
              <Text type="supporting" color="secondary" hasTabularNumbers>
                {row.treatmentItems.length} plan {row.treatmentItems.length === 1 ? "item" : "items"}
              </Text>
            )}
            {overdueItems > 0 && (
              <Text type="supporting" color="secondary" hasTabularNumbers>
                {overdueItems} overdue
              </Text>
            )}
          </TightStack>
        );
      },
    },
    {
      key: "gaps",
      header: "Trace breaks",
      width: proportional(1.8, { minWidth: 0 }),
      renderCell: (row) => (
        row.traceGaps.length === 0 ? (
          <Text color="secondary">No break detected</Text>
        ) : (
          <TightStack>
            {row.traceGaps.map((code) => (
              <Text key={code}>{traceGapLabel(code)}</Text>
            ))}
          </TightStack>
        )
      ),
    },
  ];

  const narrowColumns: TableColumn<TraceabilityRow>[] = [
    {
      key: "risk",
      header: "Risk",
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
                <InlineFact>{row.controls.length} {row.controls.length === 1 ? "control" : "controls"}</InlineFact>
                <InlineFact>{policyCount} {policyCount === 1 ? "policy" : "policies"}</InlineFact>
                <InlineFact>{totalEvidenceNodes(row)} evidence</InlineFact>
              </InlineFacts>
            )}
            body={row.traceGaps.length > 0 ? (
              <TightStack>
                {row.traceGaps.map((code) => (
                  <Text key={code} type="supporting" color="secondary">
                    {traceGapLabel(code)}
                  </Text>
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
        title="Treatment-to-evidence chains"
        headingId="iso27001-traceability-heading"
        isFocusTarget
        actions={(
          <Button
            label="Open risk register"
            variant="secondary"
            href={workspaceHref("risk-register")}
          />
        )}
      >
        {rows.length > 0 && (
          <FilterBar
            label="Filter traceability chains"
            count={filteredRows.length === rows.length
              ? `${rows.length} ${rows.length === 1 ? "risk" : "risks"}`
              : `${filteredRows.length} of ${rows.length} ${rows.length === 1 ? "risk" : "risks"}`}
          >
            <TextInput
              label="Search traceability"
              isLabelHidden
              placeholder="Search risk, control, or break"
              type="search"
              startIcon="search"
              hasClear
              value={searchField.draft}
              onChange={searchField.onChange}
              onKeyDown={searchField.onKeyDown}
            />
            <SegmentedControl
              label="Traceability filter"
              value={breaksOnly ? "breaks" : "all"}
              onChange={(value) => {
                const q = searchField.takeCommittedDraft();
                onNavigate({ section: "traceability", state: value === "breaks" ? "breaks" : null, q: q || null }, true);
              }}
            >
              <SegmentedControlItem value="all" label="All" />
              <SegmentedControlItem value="breaks" label="With breaks" />
            </SegmentedControl>
          </FilterBar>
        )}
        <RegisterTable<TraceabilityRow>
          kind="records"
          aria-label="Treatment-to-evidence traceability"
          data={filteredRows}
          idKey="riskId"
          columns={columns}
          narrowColumns={narrowColumns}
          emptyState={hasFilters ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title="No risks match the current filter"
              description="Change or clear the search and filters to see all traceability chains."
              actions={(
                <Button
                  label="Clear filters"
                  variant="secondary"
                  onClick={() => {
                    searchField.reset("");
                    onNavigate({ section: "traceability", q: null, state: null }, true);
                  }}
                />
              )}
            />
          ) : (
            <EmptyState
              isCompact
              headingLevel={3}
              title="No Reduce (Mitigate) risks recorded yet"
              description="Record a risk with treatment option Reduce (Mitigate) and link controls in the Risk register to inspect its end-to-end chain."
              actions={(
                <Button
                  label="Open risk register"
                  variant="secondary"
                  href={workspaceHref("risk-register")}
                />
              )}
            />
          )}
        />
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
            subtitle={`Risk revision ${activeRow.riskRevision} · Reduce (Mitigate)`}
            footer={(
              <Button
                label="Open risk record"
                variant="secondary"
                href={riskRecordHref(activeRow.riskId)}
              />
            )}
          >
            <PeekBlock title="Risk and treatment">
              <Facts placement="stack">
                <MetadataListItem label="Inherent rating">
                  <Text>{formatRatingPair(activeRow.inherentLikelihood, activeRow.inherentImpact) ?? "Not assessed"}</Text>
                </MetadataListItem>
                <MetadataListItem label="Residual rating">
                  <Text>{formatRatingPair(activeRow.residualLikelihood, activeRow.residualImpact) ?? "Not assessed"}</Text>
                </MetadataListItem>
                {activeRow.treatmentRationale && (
                  <MetadataListItem label="Treatment rationale">
                    <WrittenText>{activeRow.treatmentRationale}</WrittenText>
                  </MetadataListItem>
                )}
                <MetadataListItem label="Trace breaks">
                  {activeRow.traceGaps.length === 0 ? (
                    <Text color="secondary">None detected</Text>
                  ) : (
                    <TightStack>
                      {activeRow.traceGaps.map((code) => (
                        <Text key={code}>{traceGapLabel(code)}</Text>
                      ))}
                    </TightStack>
                  )}
                </MetadataListItem>
              </Facts>
            </PeekBlock>

            <PeekBlock title={`Treatment plan items (${activeRow.treatmentItems.length})`}>
              {activeRow.treatmentItems.length === 0 ? (
                <Text color="secondary">No treatment plan items recorded on this risk.</Text>
              ) : (
                <DividerRows aria-label="Treatment plan items">
                  {activeRow.treatmentItems.map((item) => (
                    <ItemLines
                      key={item.id}
                      lead={item.title}
                      supporting={(
                        <InlineFacts>
                          <InlineFact>
                            <LifecycleText kind="treatment_item" state={item.status} size="supporting" />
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

            <PeekBlock title={`Linked controls (${activeRow.controls.length})`}>
              {activeRow.controls.length === 0 ? (
                <Text color="secondary">No controls are currently linked to this risk.</Text>
              ) : (
                <DividerRows aria-label="Linked controls in traceability chain">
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
                            <InlineFact>Revision {ctrl.controlRevision}</InlineFact>
                            {ctrl.owner && <InlineFact><Person person={ctrl.owner} inline size="supporting" /></InlineFact>}
                            <InlineFact>{ctrl.evidenceDefined ? "Evidence defined" : "Evidence not defined"}</InlineFact>
                          </InlineFacts>
                        )}
                      />

                      <Facts placement="stack">
                        <MetadataListItem label="Annex A references">
                          {ctrl.annexACodes.length === 0 ? (
                            <Text color="secondary">No Annex A reference linked</Text>
                          ) : (
                            <TightStack>
                              {ctrl.annexACodes.map((ref) => (
                                <Text key={`${ref.edition}:${ref.code}`}>
                                  {ref.edition === "2022" ? (
                                    <Link href={packHref(ISO27001_PACK_KEY, ref.code)} color="inherit">
                                      <MachineText as="span">{ref.code}</MachineText> (ISO 27001:{ref.edition})
                                    </Link>
                                  ) : (
                                    <>
                                      <MachineText as="span">{ref.code}</MachineText> (ISO 27001:{ref.edition})
                                    </>
                                  )}{" "}
                                  <Text type="supporting" color="secondary">
                                    · {ref.source === "pack" ? "Pack mapping" : "Control citation"}
                                  </Text>
                                </Text>
                              ))}
                            </TightStack>
                          )}
                        </MetadataListItem>

                        <MetadataListItem label="In-force policies">
                          {ctrl.inForcePolicies.length === 0 ? (
                            <Text color="secondary">No in-force policy linked</Text>
                          ) : (
                            <TightStack>
                              {ctrl.inForcePolicies.map((policy) => (
                                <Text key={`${policy.policyId}:${policy.revision}`}>
                                  <Link href={policyRecordHref(policy.policyId)} color="inherit">
                                    {policy.title}
                                  </Link>{" "}
                                  <Text type="supporting" color="secondary">
                                    · Revision {policy.revision} · Effective <DateText value={policy.effectiveFrom} />
                                  </Text>
                                </Text>
                              ))}
                            </TightStack>
                          )}
                        </MetadataListItem>

                        <MetadataListItem label="Required evidence items">
                          {ctrl.evidence.requiredItems.length === 0 ? (
                            <Text color="secondary">None</Text>
                          ) : (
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
                          )}
                        </MetadataListItem>

                        <MetadataListItem label="Pinned checks">
                          {ctrl.evidence.checks.length === 0 ? (
                            <Text color="secondary">None</Text>
                          ) : (
                            <TightStack>
                              {ctrl.evidence.checks.map((chk) => (
                                <ItemLines
                                  key={chk.checkId}
                                  lead={(
                                    <Link href={workspaceHref("evidence", { check: chk.checkId })} color="inherit">
                                      {chk.title}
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
                          )}
                        </MetadataListItem>

                        <MetadataListItem label="Pinned documents">
                          {ctrl.evidence.documents.length === 0 ? (
                            <Text color="secondary">None</Text>
                          ) : (
                            <TightStack>
                              {ctrl.evidence.documents.map((doc) => (
                                <Text key={`${doc.documentId}:${doc.version}`}>
                                  <Link
                                    href={workspaceHref("evidence", { section: "documents", document: doc.documentId })}
                                    color="inherit"
                                  >
                                    {doc.title}
                                  </Link>{" "}
                                  <Text type="supporting" color="secondary">
                                    · Version {doc.version} · Dated <DateText value={doc.evidenceOn} />
                                  </Text>
                                </Text>
                              ))}
                            </TightStack>
                          )}
                        </MetadataListItem>

                        <MetadataListItem label="Manual evidence">
                          {ctrl.evidence.manualEvidence.length === 0 ? (
                            <Text color="secondary">None</Text>
                          ) : (
                            <TightStack>
                              {ctrl.evidence.manualEvidence.map((item) => (
                                <Text key={item.id}>
                                  <Link href={controlRecordHref(item.controlId, { tab: "evidence" })} color="inherit">
                                    {item.title}
                                  </Link>{" "}
                                  <Text type="supporting" color="secondary">
                                    · Dated <DateText value={item.evidenceOn} />
                                  </Text>
                                </Text>
                              ))}
                            </TightStack>
                          )}
                        </MetadataListItem>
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
