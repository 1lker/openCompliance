import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Heading } from "@astryxdesign/core/Heading";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { isAuthError, type ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { Actions, ContentStack, DividerRows, Facts, InlineRow, ItemLines, PageFailure, RegisterTable, TightStack } from "../ui/layout";
import { Person, type PersonRecord } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import {
  changeLabels,
  dataSharedLabels,
  dispositionLabels,
  listRevisions,
  processingRoleLabels,
  tierLabels,
  type Tiering,
  type Vendor,
} from "./transport";
import { VendorStatusText } from "./VendorFacts";

/** One recorded fact of a vendor. `read` is the plain value revisions are compared by; `show` is how it reads. */
type FieldRow = {
  key: string;
  label: string;
  read: (vendor: Vendor) => string | null;
  show: (vendor: Vendor) => ReactNode;
};

type ChangeRow = {
  key: string;
  row: FieldRow;
};

function textRow(label: string, read: (vendor: Vendor) => string | null): FieldRow {
  return {
    key: label,
    label,
    read,
    show: (vendor) => {
      const value = read(vendor);
      return value && <WrittenText>{value}</WrittenText>;
    },
  };
}

/** A web address: wraps cleanly inside its column at every width, including segments longer than the line. */
function linkRow(label: string, read: (vendor: Vendor) => string | null): FieldRow {
  return {
    key: label, label, read,
    show: (vendor) => { const value = read(vendor); return value && <WrittenText>{value}</WrittenText>; },
  };
}

function dateRow(label: string, read: (vendor: Vendor) => string | null): FieldRow {
  return { key: label, label, read, show: (vendor) => { const value = read(vendor); return value && <DateText value={value} />; } };
}

function agreementRow(label: string, reference: (vendor: Vendor) => string | null, signedOn: (vendor: Vendor) => string | null): FieldRow {
  return {
    key: label, label,
    read: (vendor) => reference(vendor) && `${reference(vendor)}|${signedOn(vendor) ?? ""}`,
    show: (vendor) => {
      const date = signedOn(vendor);
      return <>{reference(vendor)}{date && <>, signed <DateText value={date} /></>}</>;
    },
  };
}

function personRow(label: string, pick: (vendor: Vendor) => PersonRecord | null): FieldRow {
  return {
    key: label, label, read: (vendor) => pick(vendor)?.id ?? null,
    show: (vendor) => { const chosen = pick(vendor); return chosen && <Person person={chosen} />; },
  };
}

/** The fields of the Details tab and the record header, with the same labels and formats. */
function fieldRows(tiering: Tiering): FieldRow[] {
  return [
    textRow("Name", (vendor) => vendor.name),
    textRow("Service", (vendor) => vendor.service),
    personRow("Owner", (vendor) => vendor.owner),
    { key: "status", label: "Status", read: (vendor) => vendor.status, show: (vendor) => <VendorStatusText status={vendor.status} /> },
    textRow("Tier", (vendor) => vendor.tier ? tierLabels[vendor.tier] : null),
    ...tiering.questions.map((question) => textRow(question.text, (vendor) => {
      const answer = vendor.tierAnswers?.[question.id];
      return answer ? question.options.find((option) => option.id === answer)?.label ?? answer : null;
    })),
    textRow("Data shared", (vendor) => dataSharedLabels[vendor.dataShared]),
    textRow("Processing role", (vendor) => processingRoleLabels[vendor.processingRole]),
    textRow("Country", (vendor) => vendor.country),
    textRow("Legal entity", (vendor) => vendor.legalEntity),
    linkRow("Website", (vendor) => vendor.website),
    linkRow("Trust page", (vendor) => vendor.trustPageUrl),
    linkRow("Security page", (vendor) => vendor.securityPageUrl),
    linkRow("Data processing agreement link", (vendor) => vendor.dpaUrl),
    linkRow("Subprocessor list", (vendor) => vendor.subprocessorsUrl),
    agreementRow("Contract", (vendor) => vendor.contractReference, (vendor) => vendor.contractSignedOn),
    agreementRow("Data processing agreement", (vendor) => vendor.dpaReference, (vendor) => vendor.dpaSignedOn),
    textRow("Reason there is no data processing agreement", (vendor) => vendor.dpaExemptionReason),
    dateRow("Approved on", (vendor) => vendor.approvedOn),
    personRow("Approver", (vendor) => vendor.approvedBy),
    textRow("Approval conditions", (vendor) => vendor.approvalConditions),
    dateRow("Last reviewed", (vendor) => vendor.lastReviewedOn),
    dateRow("Next review", (vendor) => vendor.nextReviewOn),
    {
      key: "certificate", label: "Certificate",
      read: (vendor) => vendor.certificateName && `${vendor.certificateName}|${vendor.certificateExpiresOn ?? ""}`,
      show: (vendor) => <>{vendor.certificateName}{vendor.certificateExpiresOn && <>, expires <DateText value={vendor.certificateExpiresOn} /></>}</>,
    },
    {
      key: "offboarding", label: "Offboarding",
      read: (vendor) => vendor.endedOn && `${vendor.endedOn}|${vendor.dataDisposition}|${vendor.dispositionConfirmation}`,
      show: (vendor) => vendor.endedOn && vendor.dataDisposition
        ? <><DateText value={vendor.endedOn} /> · {dispositionLabels[vendor.dataDisposition]}: {vendor.dispositionConfirmation}</> : null,
    },
  ];
}

/** Loads revisions older than the ones the record came with, one page at a time. */
function useOlderRevisions(vendorId: string, firstCursor: string | null, onAccessChange: (error?: ApiError) => void) {
  const [revisions, setRevisions] = useState<Vendor[]>([]);
  const [cursor, setCursor] = useState(firstCursor);
  const [loading, setLoading] = useState(false);
  const [failed, setFailed] = useState(false);
  const reading = useRef<AbortController | null>(null);
  useEffect(() => () => reading.current?.abort(), []);
  const load = useCallback(() => {
    if (!cursor || reading.current) return;
    const controller = new AbortController();
    reading.current = controller;
    setLoading(true);
    setFailed(false);
    listRevisions(vendorId, cursor, controller.signal).then((page) => {
      if (controller.signal.aborted) return;
      setRevisions((current) => {
        const seen = new Set(current.map(({ revision }) => revision));
        return [...current, ...page.revisions.filter(({ revision }) => !seen.has(revision))];
      });
      setCursor(page.nextBefore);
    }, (failure: unknown) => {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) onAccessChange(failure);
      else setFailed(true);
    }).finally(() => {
      if (reading.current === controller) reading.current = null;
      if (!controller.signal.aborted) setLoading(false);
    });
  }, [cursor, vendorId, onAccessChange]);
  return { revisions, hasMore: cursor !== null, loading, failed, load };
}

function RevisionFacts({ vendor, rows }: { vendor: Vendor; rows: FieldRow[] }) {
  return (
    <Facts
      placement="stack"
      items={rows.map((row) => ({ label: row.label, value: row.show(vendor) }))}
    />
  );
}

function Absent() {
  return <Text color="secondary">None</Text>;
}

function Revision({ revision, previous, rows }: { revision: Vendor; previous: Vendor | undefined; rows: FieldRow[] }) {
  const changed = previous ? rows.filter((row) => row.read(revision) !== row.read(previous)) : [];
  const unchanged = rows.filter((row) => !changed.includes(row) && row.read(revision) !== null);
  const changeRows: ChangeRow[] = changed.map((row) => ({ key: row.key, row }));
  const changeColumns: TableColumn<ChangeRow>[] = previous
    ? [
      {
        key: "field",
        header: "Field",
        width: proportional(1.4, { minWidth: 0 }),
        renderCell: ({ row }) => <Text color="secondary">{row.label}</Text>,
      },
      {
        key: "was",
        header: "Was",
        width: proportional(1.3, { minWidth: 0 }),
        renderCell: ({ row }) => (row.read(previous) === null ? <Absent /> : row.show(previous)),
      },
      {
        key: "now",
        header: "Now",
        width: proportional(1.8, { minWidth: 0 }),
        renderCell: ({ row }) => (row.read(revision) === null ? <Absent /> : row.show(revision)),
      },
    ]
    : [];
  const narrowChangeColumns: TableColumn<ChangeRow>[] = previous
    ? [{
      key: "field",
      header: "Changes",
      width: proportional(1, { minWidth: 0 }),
      renderCell: ({ row }) => (
        <ItemLines lead={<Text type="supporting" color="secondary">{row.label}</Text>}>
          <InlineRow vAlign="start">
            {row.read(previous) === null ? <Absent /> : row.show(previous)}
            <Text as="span" color="secondary" aria-hidden="true">→</Text>
            <VisuallyHidden>changed to</VisuallyHidden>
            {row.read(revision) === null ? <Absent /> : row.show(revision)}
          </InlineRow>
        </ItemLines>
      ),
    }]
    : [];

  return (
    <ContentStack>
      <TightStack>
        <Heading level={2}>Revision {revision.revision} · {changeLabels[revision.change]}</Heading>
        <Person person={revision.revisedBy} secondary={<DateText value={revision.revisedAt} withTime />} inline />
      </TightStack>
      {previous && changeRows.length > 0 && (
        <RegisterTable
          kind="log"
          aria-label={`Changes in revision ${revision.revision}`}
          hasHover={false}
          verticalAlign="top"
          data={changeRows}
          idKey="key"
          columns={changeColumns}
          narrowColumns={narrowChangeColumns}
        />
      )}
      {unchanged.length > 0 && (
        <Collapsible defaultIsOpen={false} trigger={<Text as="span">Show full revision</Text>}>
          <RevisionFacts vendor={revision} rows={unchanged} />
        </Collapsible>
      )}
    </ContentStack>
  );
}

/** Revisions newest first, each with only what it changed against the revision before it. */
export function History({ vendorId, revisions, nextBefore, tiering, onAccessChange }: {
  vendorId: string;
  revisions: Vendor[];
  nextBefore: string | null;
  tiering: Tiering;
  onAccessChange: (error?: ApiError) => void;
}) {
  const rows = useMemo(() => fieldRows(tiering), [tiering]);
  const older = useOlderRevisions(vendorId, nextBefore, onAccessChange);
  const all = useMemo(() => [
    ...revisions,
    ...older.revisions.filter((item) => !revisions.some(({ revision }) => revision === item.revision)),
  ].sort((a, b) => b.revision - a.revision), [revisions, older.revisions]);
  return (
    <ContentStack>
      <DividerRows aria-label="Revisions">
        {all.map((revision) => (
          <Revision key={revision.revision} revision={revision} rows={rows}
            previous={all.find(({ revision: number }) => number === revision.revision - 1)} />
        ))}
      </DividerRows>
      {older.failed && (
        <PageFailure
          kind="load"
          title="Earlier revisions could not be loaded."
          onRetry={older.load}
        />
      )}
      {older.hasMore && !older.failed && (
        <Actions>
          <Button label="Show earlier revisions" variant="secondary" isLoading={older.loading} onClick={older.load} />
        </Actions>
      )}
    </ContentStack>
  );
}
