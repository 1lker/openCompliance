import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMemo, useState } from "react";
import { controlHref, controlRecordHref } from "../controls/links";
import { packHref } from "../framework-packs/pack-display";
import { riskRecordHref } from "../risk-register/route";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import {
  Actions,
  ContentStack,
  DividerRows,
  Facts,
  InlineFact,
  InlineFacts,
  ItemLines,
  MachineText,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { personName } from "../ui/personName";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { DueText } from "../ui/status/DueText";
import { EvidenceItemStateText } from "../ui/status/EvidenceItemStateText";
import { WrittenText } from "../ui/WrittenText";
import {
  formatRiskRating,
  traceGapLabel,
  TREATMENT_ITEM_STATUS_LABELS,
} from "./labels";
import { ISO27001_PACK_KEY } from "./route";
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
}: {
  rows: readonly TraceabilityRow[];
}) {
  const [selectedRiskId, setSelectedRiskId] = useState<string | null>(null);

  const selectedRow = useMemo(
    () => (selectedRiskId ? rows.find((row) => row.riskId === selectedRiskId) ?? null : null),
    [selectedRiskId, rows],
  );

  const columns: TableColumn<TraceabilityRow>[] = [
    {
      key: "risk",
      header: "Risk",
      width: proportional(2.0, { minWidth: 140 }),
      renderCell: (row) => (
        <ItemLines
          lead={(
            <Link href={riskRecordHref(row.riskId)} hasUnderline>
              {row.riskTitle}
            </Link>
          )}
          supporting={(
            <InlineFacts>
              <InlineFact>Inherent: {formatRiskRating(row.inherentLikelihood, row.inherentImpact)}</InlineFact>
              <InlineFact>Residual: {formatRiskRating(row.residualLikelihood, row.residualImpact)}</InlineFact>
            </InlineFacts>
          )}
        />
      ),
    },
    {
      key: "controls",
      header: "Controls & Annex A",
      width: proportional(1.4, { minWidth: 112 }),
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
      width: pixel(84),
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
      width: proportional(1.1, { minWidth: 100 }),
      renderCell: (row) => {
        const evCount = totalEvidenceNodes(row);
        const overdueItems = row.treatmentItems.filter((item) => item.overdue).length;
        return (
          <ItemLines
            lead={`${evCount} evidence ${evCount === 1 ? "record" : "records"}`}
            supporting={row.treatmentItems.length > 0
              ? `${row.treatmentItems.length} plan ${row.treatmentItems.length === 1 ? "item" : "items"}${overdueItems > 0 ? ` · ${overdueItems} overdue` : ""}`
              : "No treatment plan items"}
          />
        );
      },
    },
    {
      key: "gaps",
      header: "Trace breaks",
      width: proportional(1.1, { minWidth: 100 }),
      renderCell: (row) => (
        row.traceGaps.length === 0 ? (
          <Text color="secondary">No break detected</Text>
        ) : (
          <Text>{row.traceGaps.map(traceGapLabel).join(" · ")}</Text>
        )
      ),
    },
    {
      key: "actions",
      header: "Actions",
      width: pixel(104),
      renderCell: (row) => (
        <Button
          label="Inspect"
          aria-label={`Inspect traceability chain for ${row.riskTitle}`}
          variant="ghost"
          onClick={() => setSelectedRiskId(row.riskId)}
        />
      ),
    },
  ];

  const narrowColumns: TableColumn<TraceabilityRow>[] = [
    {
      key: "risk",
      header: "Risk",
      renderCell: (row) => (
        <ItemLines
          lead={(
            <Link href={riskRecordHref(row.riskId)} hasUnderline>
              {row.riskTitle}
            </Link>
          )}
          supporting={(
            <InlineFacts>
              <InlineFact>{row.controls.length} {row.controls.length === 1 ? "control" : "controls"}</InlineFact>
              <InlineFact>{totalInForcePolicies(row)} policies</InlineFact>
              <InlineFact>{totalEvidenceNodes(row)} evidence</InlineFact>
              {row.traceGaps.length > 0 && <InlineFact>{row.traceGaps.map(traceGapLabel).join(", ")}</InlineFact>}
            </InlineFacts>
          )}
          body={(
            <Actions align="start">
              <Button
                label="Inspect"
                aria-label={`Inspect traceability chain for ${row.riskTitle}`}
                variant="ghost"
                onClick={() => setSelectedRiskId(row.riskId)}
              />
            </Actions>
          )}
        />
      ),
    },
  ];

  return (
    <>
      <Region
        title="Treatment-to-evidence traceability"
        description="Live chain for every risk treated with Reduce (Mitigate): risk → linked controls → Annex A references with edition → in-force policies → evidence."
        actions={(
          <Button label="Open risk register" variant="secondary" href={workspaceHref("risk-register")} />
        )}
      >
        <RegisterTable<TraceabilityRow>
          kind="records"
          aria-label="Treatment-to-evidence traceability"
          data={rows}
          idKey="riskId"
          columns={columns}
          narrowColumns={narrowColumns}
          emptyState={(
            <EmptyState
              isCompact
              headingLevel={3}
              title="No Reduce (Mitigate) risks recorded yet"
              description="Record a risk with treatment option Reduce (Mitigate) and link controls in the Risk register to inspect its end-to-end chain."
              actions={(
                <Button label="Open risk register" variant="secondary" href={workspaceHref("risk-register")} />
              )}
            />
          )}
        />
      </Region>

      {selectedRow && (
        <InfoDrawer
          isOpen
          onClose={() => setSelectedRiskId(null)}
          wholeTimes
          title={selectedRow.riskTitle}
          subtitle={`Risk revision ${selectedRow.riskRevision} · Reduce (Mitigate)`}
          footer={(
            <Button
              label="Open risk record"
              variant="secondary"
              href={riskRecordHref(selectedRow.riskId)}
            />
          )}
        >
          <PeekBlock title="Risk and treatment">
            <Facts placement="stack">
              <MetadataListItem label="Risk record">
                <Link href={riskRecordHref(selectedRow.riskId)} hasUnderline>
                  {selectedRow.riskTitle}
                </Link>
              </MetadataListItem>
              <MetadataListItem label="Inherent rating">
                <Text>{formatRiskRating(selectedRow.inherentLikelihood, selectedRow.inherentImpact)}</Text>
              </MetadataListItem>
              <MetadataListItem label="Residual rating">
                <Text>{formatRiskRating(selectedRow.residualLikelihood, selectedRow.residualImpact)}</Text>
              </MetadataListItem>
              {selectedRow.treatmentRationale && (
                <MetadataListItem label="Treatment rationale">
                  <WrittenText>{selectedRow.treatmentRationale}</WrittenText>
                </MetadataListItem>
              )}
              <MetadataListItem label="Trace breaks">
                <Text color={selectedRow.traceGaps.length === 0 ? "secondary" : undefined}>
                  {selectedRow.traceGaps.length === 0
                    ? "None detected"
                    : selectedRow.traceGaps.map(traceGapLabel).join(" · ")}
                </Text>
              </MetadataListItem>
            </Facts>
          </PeekBlock>

          <PeekBlock title={`Treatment plan items (${selectedRow.treatmentItems.length})`}>
            {selectedRow.treatmentItems.length === 0 ? (
              <Text color="secondary">No treatment plan items recorded on this risk.</Text>
            ) : (
              <DividerRows aria-label="Treatment plan items">
                {selectedRow.treatmentItems.map((item) => (
                  <ItemLines
                    key={item.id}
                    lead={item.title}
                    supporting={(
                      <InlineFacts>
                        <InlineFact>{TREATMENT_ITEM_STATUS_LABELS[item.status]}</InlineFact>
                        <InlineFact>{personName(item.owner)}</InlineFact>
                        <InlineFact>
                          <DueText
                            date={item.dueOn}
                            state={item.overdue ? "overdue" : "none"}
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

          <PeekBlock title={`Linked controls (${selectedRow.controls.length})`}>
            {selectedRow.controls.length === 0 ? (
              <Text color="secondary">No controls are currently linked to this risk.</Text>
            ) : (
              <DividerRows aria-label="Linked controls in traceability chain">
                {selectedRow.controls.map((ctrl) => (
                  <ContentStack key={ctrl.controlId}>
                    <ItemLines
                      lead={(
                        <Link href={controlHref(ctrl.controlId, ctrl.controlRevision)} hasUnderline>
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
                                  <Link href={packHref(ISO27001_PACK_KEY, ref.code)} hasUnderline>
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
                                <Link href={workspaceHref("policies")} hasUnderline>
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
                                  <Link href={controlRecordHref(ctrl.controlId, { tab: "evidence" })} hasUnderline>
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
                                  <Link href={workspaceHref("evidence", { check: chk.checkId })} hasUnderline>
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
                                  hasUnderline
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
                                <Link href={controlRecordHref(item.controlId, { tab: "evidence" })} hasUnderline>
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
    </>
  );
}
