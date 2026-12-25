import { useTranslation } from "react-i18next";
import { formatInlineCount, tierAnswer, tierQuestion, translate } from "./labels";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { isAuthError, type ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { Actions, ContentStack, Facts, PageFailure, Timeline, TimelineEntry, type TimelineChange, type TimelineTone } from "../ui/layout";
import type { OcIconName } from "../ui/icons";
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

/** The timeline mark of each kind of change. */
const changeSigns: Record<Vendor["change"], { icon: OcIconName; tone?: TimelineTone }> = {
  created: { icon: "oc:add" },
  edited: { icon: "oc:draft" },
  tiered: { icon: "oc:draft" },
  approved: { icon: "oc:approved", tone: "success" },
  in_use: { icon: "oc:statusOn", tone: "success" },
  reviewed: { icon: "oc:inReview" },
  ended: { icon: "oc:retired" },
  reopened: { icon: "oc:withdrawn", tone: "warning" },
};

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
      return <WrittenText>{ref}{date && <>{translate("signedDate")} <DateText value={date} /></>}</WrittenText>;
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
    textRow(translate("name"), (vendor) => vendor.name),
    textRow(translate("service"), (vendor) => vendor.service),
    personRow(translate("owner"), (vendor) => vendor.owner),
    { key: "status", label: translate("status"), read: (vendor) => vendor.status, show: (vendor) => <VendorStatusText status={vendor.status} /> },
    textRow(translate("tier"), (vendor) => vendor.tier ? tierLabels[vendor.tier] : null),
    ...tiering.questions.map((question) => textRow(tierQuestion(question), (vendor) => {
      const answer = vendor.tierAnswers?.[question.id];
      return answer ? tierAnswer(answer, question.options.find((option) => option.id === answer)?.label ?? answer) : null;
    })),
    textRow(translate("dataShared"), (vendor) => vendor.dataShared && dataSharedLabels[vendor.dataShared]),
    textRow(translate("processingRole"), (vendor) => vendor.processingRole && processingRoleLabels[vendor.processingRole]),
    textRow(translate("country"), (vendor) => vendor.country),
    textRow(translate("legalEntity"), (vendor) => vendor.legalEntity),
    textRow(translate("website"), (vendor) => vendor.website),
    textRow(translate("trustPage"), (vendor) => vendor.trustPageUrl),
    textRow(translate("securityPage"), (vendor) => vendor.securityPageUrl),
    textRow(translate("dataProcessingAgreementLink"), (vendor) => vendor.dpaUrl),
    textRow(translate("subprocessorList"), (vendor) => vendor.subprocessorsUrl),
    agreementRow(translate("contract"), (vendor) => vendor.contractReference, (vendor) => vendor.contractSignedOn),
    agreementRow(translate("dataProcessingAgreement"), (vendor) => vendor.dpaReference, (vendor) => vendor.dpaSignedOn),
    textRow(translate("reasonThereIsNoDataProcessingAgreement"), (vendor) => vendor.dpaExemptionReason),
    dateRow(translate("approvedOn"), (vendor) => vendor.approvedOn),
    personRow(translate("approver"), (vendor) => vendor.approvedBy),
    textRow(translate("approvalConditions"), (vendor) => vendor.approvalConditions),
    dateRow(translate("lastReviewed"), (vendor) => vendor.lastReviewedOn),
    dateRow(translate("nextReview"), (vendor) => vendor.nextReviewOn),
    {
      key: "certificate", label: translate("certificate"),
      read: (vendor) => vendor.certificateName && `${vendor.certificateName}|${vendor.certificateExpiresOn ?? ""}`,
      show: (vendor) => vendor.certificateName
        ? <WrittenText>{vendor.certificateName}{vendor.certificateExpiresOn && <>{translate("expiresDate")} <DateText value={vendor.certificateExpiresOn} /></>}</WrittenText>
        : null,
    },
    {
      key: "offboarding", label: translate("offboarding"),
      read: (vendor) => vendor.endedOn && `${vendor.endedOn}|${vendor.dataDisposition}|${vendor.dispositionConfirmation}`,
      show: (vendor) => vendor.endedOn && vendor.dataDisposition
        ? <WrittenText><DateText value={vendor.endedOn} /> · {translate("disposition", { status: dispositionLabels[vendor.dataDisposition], confirmation: vendor.dispositionConfirmation })}</WrittenText>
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
  const { t: tVendor } = useTranslation("vendors");
  return <Text color="secondary">{tVendor("none")}</Text>;
}

function Revision({ revision, previous, rows }: { revision: Vendor; previous: Vendor | undefined; rows: FieldRow[] }) {
  const { t: tVendor } = useTranslation("vendors");
  const changed = previous ? rows.filter((row) => row.read(revision) !== row.read(previous)) : [];
  const unchanged = rows.filter((row) => !changed.includes(row) && row.read(revision) !== null);
  const changes: TimelineChange[] = [
    ...(revision.reopenReason
      ? [{ key: "reopenReason", label: tVendor("reasonForReopening"), after: <WrittenText>{revision.reopenReason}</WrittenText> }]
      : []),
    ...(previous
      ? changed.map((row) => ({
        key: row.label,
        label: row.label,
        before: row.read(previous) === null ? <Absent /> : row.show(previous),
        after: row.read(revision) === null ? <Absent /> : row.show(revision),
      }))
      : []),
  ];
  return (
    <TimelineEntry
      {...changeSigns[revision.change]}
      headingLevel={2}
      title={tVendor("revision", { number: formatInlineCount(revision.revision), change: changeLabels[revision.change] })}
      at={<DateText value={revision.revisedAt} withTime />}
      by={[<Person key="by" person={revision.revisedBy} inline />]}
      changes={changes}
      revision={revision.revision}
      full={unchanged.length > 0 ? <RevisionFacts vendor={revision} rows={unchanged} /> : undefined}
    />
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
  const { t: tVendor } = useTranslation("vendors");
  const rows = fieldRows(tiering);
  const older = useOlderRevisions(vendorId, nextBefore, onAccessChange);
  const all = useMemo(() => [
    ...revisions,
    ...older.revisions.filter((item) => !revisions.some(({ revision }) => revision === item.revision)),
  ].sort((a, b) => b.revision - a.revision), [revisions, older.revisions]);
  return (
    <ContentStack>
      <Timeline aria-label={tVendor("revisions")}>
        {all.map((revision) => (
          <Revision key={revision.revision} revision={revision} rows={rows}
            previous={all.find(({ revision: number }) => number === revision.revision - 1)} />
        ))}
      </Timeline>
      {older.failed && (
        <PageFailure
          kind="load"
          title={tVendor("historyLoadFailed")}
          onRetry={older.load}
        />
      )}
      {older.hasMore && !older.failed && (
        <Actions>
          <Button label={tVendor("showEarlierRevisions")} variant="secondary" isLoading={older.loading} onClick={older.load} />
        </Actions>
      )}
    </ContentStack>
  );
}
