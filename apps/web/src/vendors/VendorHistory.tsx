import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { isAuthError, type ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { Actions, ContentStack, DividerRows, Facts, InlineRow, PageFailure, TightStack } from "../ui/layout";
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

function dateRow(label: string, read: (vendor: Vendor) => string | null): FieldRow {
  return { key: label, label, read, show: (vendor) => { const value = read(vendor); return value && <DateText value={value} />; } };
}

function agreementRow(label: string, reference: (vendor: Vendor) => string | null, signedOn: (vendor: Vendor) => string | null): FieldRow {
  return {
    key: label, label,
    read: (vendor) => reference(vendor) && `${reference(vendor)}|${signedOn(vendor) ?? ""}`,
    show: (vendor) => {
      const ref = reference(vendor);
      if (!ref) return null;
      const date = signedOn(vendor);
      return <WrittenText>{ref}{date && <>, signed <DateText value={date} /></>}</WrittenText>;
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
    textRow("Website", (vendor) => vendor.website),
    textRow("Trust page", (vendor) => vendor.trustPageUrl),
    textRow("Security page", (vendor) => vendor.securityPageUrl),
    textRow("Data processing agreement link", (vendor) => vendor.dpaUrl),
    textRow("Subprocessor list", (vendor) => vendor.subprocessorsUrl),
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
      show: (vendor) => vendor.certificateName
        ? <WrittenText>{vendor.certificateName}{vendor.certificateExpiresOn && <>, expires <DateText value={vendor.certificateExpiresOn} /></>}</WrittenText>
        : null,
    },
    {
      key: "offboarding", label: "Offboarding",
      read: (vendor) => vendor.endedOn && `${vendor.endedOn}|${vendor.dataDisposition}|${vendor.dispositionConfirmation}`,
      show: (vendor) => vendor.endedOn && vendor.dataDisposition
        ? <WrittenText><DateText value={vendor.endedOn} /> · {dispositionLabels[vendor.dataDisposition]}: {vendor.dispositionConfirmation}</WrittenText>
        : null,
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
  const [expanded, setExpanded] = useState(false);
  const changed = previous ? rows.filter((row) => row.read(revision) !== row.read(previous)) : [];
  const unchanged = rows.filter((row) => !changed.includes(row) && row.read(revision) !== null);
  const changeItems = [
    ...(revision.reopenReason
      ? [{ label: "Reason for reopening", value: <WrittenText>{revision.reopenReason}</WrittenText> }]
      : []),
    ...(previous
      ? changed.map((row) => ({
        label: row.label,
        value: (
          <InlineRow vAlign="start">
            {row.read(previous) === null ? <Absent /> : row.show(previous)}
            <Text as="span" color="secondary" role="img" aria-label="changed to">→</Text>
            {row.read(revision) === null ? <Absent /> : row.show(revision)}
          </InlineRow>
        ),
      }))
      : []),
  ];
  return (
    <ContentStack>
      <TightStack>
        <Heading level={3} accessibilityLevel={2}>Revision {revision.revision} · {changeLabels[revision.change]}</Heading>
        <Person person={revision.revisedBy} secondary={<DateText value={revision.revisedAt} withTime />} inline />
      </TightStack>
      {changeItems.length > 0 && (
        <Facts
          placement="stack"
          items={changeItems}
        />
      )}
      {unchanged.length > 0 && (
        <Collapsible
          isOpen={expanded}
          onOpenChange={setExpanded}
          trigger={<Text as="span">{expanded ? "Hide full revision" : "Show full revision"}</Text>}
        >
          <ContentStack>
            <RevisionFacts vendor={revision} rows={unchanged} />
          </ContentStack>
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
