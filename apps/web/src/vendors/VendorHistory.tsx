import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Grid } from "@astryxdesign/core/Grid";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { StackItem } from "@astryxdesign/core/Stack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { ApiError } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Person, type PersonRecord } from "../ui/Person";
import {
  changeLabels,
  dataSharedLabels,
  dispositionLabels,
  listRevisions,
  processingRoleLabels,
  tierLabels,
  VendorApiError,
  type Tiering,
  type Vendor,
} from "./transport";
import { VendorStatusText } from "./VendorFacts";

/** One recorded fact of a vendor. `read` is the plain value revisions are compared by; `show` is how it reads. */
interface FieldRow {
  key: string;
  label: string;
  read: (vendor: Vendor) => string | null;
  show: (vendor: Vendor) => ReactNode;
}

function textRow(label: string, read: (vendor: Vendor) => string | null): FieldRow {
  return { key: label, label, read, show: read };
}

/** A web address: it wraps between its parts, and inside a part longer than the line. */
function linkRow(label: string, read: (vendor: Vendor) => string | null): FieldRow {
  return {
    key: label, label, read,
    show: (vendor) => { const value = read(vendor); return value && <span className="oc-break-at-separators"><BreakAtSeparators value={value} /></span>; },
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
      setRevisions((current) => [...current, ...page.revisions]);
      setCursor(page.nextBefore);
    }, (failure: unknown) => {
      if (controller.signal.aborted) return;
      if (failure instanceof VendorApiError && failure.status === 401) onAccessChange(failure);
      else setFailed(true);
    }).finally(() => {
      if (reading.current === controller) reading.current = null;
      setLoading(false);
    });
  }, [cursor, vendorId, onAccessChange]);
  return { revisions, hasMore: cursor !== null, loading, failed, load };
}

function historyLabel(narrow: boolean) {
  return narrow ? { position: "top" as const } : { position: "start" as const, width: "25%" };
}

function Facts({ vendor, rows, narrow }: { vendor: Vendor; rows: FieldRow[]; narrow: boolean }) {
  return (
    <MetadataList label={historyLabel(narrow)}>
      {rows.map((row) => <MetadataListItem key={row.key} label={row.label}>{row.show(vendor)}</MetadataListItem>)}
    </MetadataList>
  );
}

function Absent() {
  return <Text color="secondary">None</Text>;
}

function Revision({ revision, previous, rows, narrow }: { revision: Vendor; previous: Vendor | undefined; rows: FieldRow[]; narrow: boolean }) {
  const changed = previous ? rows.filter((row) => row.read(revision) !== row.read(previous)) : [];
  const unchanged = rows.filter((row) => !changed.includes(row) && row.read(revision) !== null);
  return (
    <ListItem
      label={<Heading level={2}>Revision {revision.revision} · {changeLabels[revision.change]}</Heading>}
      description={(
        <VStack gap={2}>
          <Person person={revision.revisedBy} secondary={<DateText value={revision.revisedAt} withTime />} inline />
          {previous && changed.length > 0 && (
            <MetadataList label={historyLabel(narrow)}>
              {changed.map((row) => (
                <MetadataListItem key={row.key} label={row.label}>
                  <Grid columns={narrow ? 1 : 2} gap={narrow ? 1 : 4} align="start">
                    <StackItem>
                      <VStack gap={0.5}>
                        <Text type="supporting" color="secondary">Was</Text>
                        {row.read(previous) === null ? <Absent /> : row.show(previous)}
                      </VStack>
                    </StackItem>
                    <StackItem>
                      <VStack gap={0.5}>
                        <Text type="supporting" color="secondary">Now</Text>
                        {row.read(revision) === null ? <Absent /> : row.show(revision)}
                      </VStack>
                    </StackItem>
                  </Grid>
                </MetadataListItem>
              ))}
            </MetadataList>
          )}
          {unchanged.length > 0 && (
            <Collapsible defaultIsOpen={false} trigger={<Text as="span">Show full revision</Text>}>
              <Facts vendor={revision} rows={unchanged} narrow={narrow} />
            </Collapsible>
          )}
        </VStack>
      )} />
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
  const narrow = useIsNarrow();
  const older = useOlderRevisions(vendorId, nextBefore, onAccessChange);
  const all = useMemo(() => [
    ...revisions,
    ...older.revisions.filter((item) => !revisions.some(({ revision }) => revision === item.revision)),
  ].sort((a, b) => b.revision - a.revision), [revisions, older.revisions]);
  return (
    <VStack gap={3}>
      <List aria-label="Revisions" hasDividers edge="flush">
        {all.map((revision) => (
          <Revision key={revision.revision} revision={revision} rows={rows} narrow={narrow}
            previous={all.find(({ revision: number }) => number === revision.revision - 1)} />
        ))}
      </List>
      {older.failed && <Banner status="error" role="alert" title="Earlier revisions could not be loaded." />}
      {older.hasMore && (
        <HStack><Button label="Show earlier revisions" variant="secondary" isLoading={older.loading} onClick={older.load} /></HStack>
      )}
    </VStack>
  );
}
