import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import type { ApiError, WorkspaceAccess } from "../api";
import type { NeedsAttentionSnapshot } from "../overview-workflow/workflowState";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { FORMER_OPERATOR_LABEL, NO_OWNER_LABEL } from "../ui/Person";
import {
  attentionGroupKeys,
  attentionRowHref,
  attentionTotal,
  type AttentionGroup,
  type AttentionGroupKey,
  type AttentionRow,
} from "./transport";
import { useNeedsAttention } from "./useNeedsAttention";
import "./needs-attention.css";

const groupTitles: Record<AttentionGroupKey, string> = {
  overdueReviews: "Control reviews overdue",
  expiredExceptions: "Expired exceptions on failing checks",
  overdueRemediations: "Remediation tasks overdue",
  missingOwners: "Missing or inactive owners",
  scopeEvidenceGaps: "Scoped controls without current evidence",
  policyReviews: "Policy drafts awaiting review",
  auditorFollowUps: "Open reviewer follow-ups",
  vendorReviewsOverdue: "Vendor reviews overdue",
  vendorReviewsDueSoon: "Vendor reviews due soon",
  vendorCertificatesExpired: "Expired vendor certificates",
  vendorCertificatesExpiring: "Vendor certificates expiring soon",
};

const sinceLabels: Record<AttentionGroupKey, string> = {
  overdueReviews: "Overdue · review due",
  expiredExceptions: "Expired",
  overdueRemediations: "Overdue · due",
  missingOwners: "",
  scopeEvidenceGaps: "",
  policyReviews: "Drafted",
  auditorFollowUps: "Requested",
  vendorReviewsOverdue: "Overdue · review due",
  vendorReviewsDueSoon: "Review due",
  vendorCertificatesExpired: "Expired",
  vendorCertificatesExpiring: "Expires",
};

const recordKindLabels: Record<AttentionRow["recordKind"], string> = {
  control: "Control",
  risk: "Risk",
  remediation: "Remediation",
  exception: "Exception",
  policy: "Policy",
  follow_up: "Follow-up",
  vendor: "Vendor",
  evidence_request: "Evidence request",
};

const datePattern = /^\d{4}-\d{2}-\d{2}$/;
const pendingRows = 3;

function Since({ value }: { value: string }) {
  return <DateText value={value} withTime={!datePattern.test(value)} />;
}

/** The owner by name; the member ID stands in only for a release that sends no person. */
function Owner({ row }: { row: AttentionRow }) {
  if (!row.ownerMemberId) return <>{NO_OWNER_LABEL}</>;
  return (
    <>
      Owner <bdi>{row.owner ? personInSentence(row.owner, row.ownerActive) : row.ownerMemberId}</bdi>
      {row.owner || row.ownerActive ? "" : ` (${FORMER_OPERATOR_LABEL.toLowerCase()})`}
    </>
  );
}

/** A request whose assignee left: it waits on nobody until an operator reassigns it. */
function AssigneeInactive() {
  return <LifecycleText kind="evidence_request" state="assignee_inactive" />;
}

function AttentionRowItem({ groupKey, row }: { groupKey: AttentionGroupKey; row: AttentionRow }) {
  const sinceLabel = sinceLabels[groupKey];
  const scopes = row.scopeEntries.map((entry) => entry.name).join(", ");
  return (
    <ListItem
      href={attentionRowHref(row)}
      align="first-line"
      label={<Text as="span" className="needs-attention-label">{row.label}</Text>}
      description={
        <Text type="supporting" color="secondary" hasTabularNumbers className="needs-attention-meta">
          {recordKindLabels[row.recordKind]}
          {sinceLabel && row.since && (
            <>
              {" · "}
              {sinceLabel} <Since value={row.since} />
            </>
          )}
          {" · "}
          {row.recordKind === "evidence_request" ? <AssigneeInactive /> : <Owner row={row} />}
          {scopes && <> · Scope {scopes}</>}
        </Text>
      }
    />
  );
}

function AttentionGroupSection({ groupKey, group }: { groupKey: AttentionGroupKey; group: AttentionGroup }) {
  const headingId = `needs-attention-${groupKey}`;
  return (
    <VStack as="section" gap={0} aria-labelledby={headingId} className="needs-attention-group">
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap" className="needs-attention-group-header">
        <Heading level={3} id={headingId}>
          {groupTitles[groupKey]}
        </Heading>
        <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
          {group.total} · Oldest first
        </Text>
      </HStack>
      <List aria-labelledby={headingId} hasDividers>
        {group.rows.map((row) => (
          <AttentionRowItem key={`${row.recordKind}:${row.id}:${row.checkId ?? ""}`} groupKey={groupKey} row={row} />
        ))}
      </List>
      {group.partial && (
        <Text as="p" type="supporting" color="secondary" hasTabularNumbers className="needs-attention-partial">
          {group.rows.length} of {group.total} shown.
        </Text>
      )}
    </VStack>
  );
}

function NeedsAttentionPending() {
  return (
    <VStack gap={0} className="overview-surface">
      <VisuallyHidden role="status">Loading records that need attention</VisuallyHidden>
      <VStack gap={0} aria-busy="true" aria-hidden="true">
        {Array.from({ length: pendingRows }, (_, index) => (
          <VStack key={index} gap={0}>
            {index > 0 && <Divider />}
            <VStack gap={1} className="needs-attention-pending-row">
              <Skeleton width="min(70%, 16rem)" height="var(--spacing-4)" radius={1} />
              <Skeleton width="min(50%, 10rem)" height="var(--spacing-3)" radius={1} />
            </VStack>
          </VStack>
        ))}
      </VStack>
    </VStack>
  );
}

export default function NeedsAttention({
  access,
  onAccessChange,
  onSnapshot,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  onSnapshot?: (snapshot: NeedsAttentionSnapshot) => void;
}) {
  const { data, status, retry } = useNeedsAttention({ access, onAccessChange, onSnapshot });
  const groups = data ? attentionGroupKeys.filter((key) => data.groups[key].total > 0) : [];

  return (
    <VStack as="section" aria-labelledby="needs-attention-heading" gap={2} className="overview-workflow-section">
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap" className="overview-section-header">
        <Heading level={2} id="needs-attention-heading" tabIndex={-1}>
          Needs attention
        </Heading>
        {data && (
          <Text as="p" type="supporting" color="secondary" hasTabularNumbers>
            {attentionTotal(data.groups)} across all program scope entries · As of{" "}
            <DateText value={data.asOf} withTime />
          </Text>
        )}
      </HStack>

      {status === "loading" && !data && <NeedsAttentionPending />}
      {status === "unavailable" && (
        <Banner role="alert" status="warning" title="Records that need attention are unavailable." />
      )}
      {status === "error" && (
        <Banner
          role="alert"
          status="error"
          title={data ? "Could not refresh records that need attention." : "Could not load records that need attention."}
          endContent={<Button label="Retry loading records that need attention" variant="secondary" onClick={retry} />}
        />
      )}
      {data &&
        (groups.length ? (
          <VStack gap={0} className="overview-surface needs-attention-groups">
            {groups.map((key, index) => (
              <VStack key={key} gap={0}>
                {index > 0 && <Divider />}
                <AttentionGroupSection groupKey={key} group={data.groups[key]} />
              </VStack>
            ))}
          </VStack>
        ) : (
          <VStack gap={0.5} className="overview-quiet-empty">
            <Text as="p" weight="semibold">
              Nothing needs attention
            </Text>
            <Text as="p" type="supporting" color="secondary">
              Watching control review dates, expired exceptions, owners, scoped control evidence, policy drafts and
              reviewer follow-ups across every program scope entry.
            </Text>
          </VStack>
        ))}
    </VStack>
  );
}
