import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Selector } from "@astryxdesign/core/Selector";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { Person } from "../ui/Person";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import { NONCONFORMITY_SOURCE_LABELS, NONCONFORMITY_STATUS_LABELS, SEVERITY_LABELS } from "./constants";
import { nonconformitiesQuery, nonconformityDetailQuery } from "./queries";
import { governanceHref, nonconformityHref, type GovernanceRoute } from "./route";
import { NonconformityStatusText } from "./StatusBadges";
import type { Nonconformity, NonconformitySourceKind, NonconformityStatus } from "./types";

const STATUS_OPTIONS = [
  { value: "", label: "All statuses" },
  ...(Object.keys(NONCONFORMITY_STATUS_LABELS) as NonconformityStatus[]).map((value) => ({
    value,
    label: NONCONFORMITY_STATUS_LABELS[value],
  })),
];

const SOURCE_OPTIONS = [
  { value: "", label: "All sources" },
  ...(Object.keys(NONCONFORMITY_SOURCE_LABELS) as NonconformitySourceKind[]).map((value) => ({
    value,
    label: NONCONFORMITY_SOURCE_LABELS[value],
  })),
];

function NonconformityPeek({
  access,
  nonconformityId,
  operator,
  onClose,
  onOpenFull,
  onReviewEffectiveness,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  nonconformityId: string;
  operator: boolean;
  onClose: () => void;
  onOpenFull: (id: string) => void;
  onReviewEffectiveness: (id: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const detailQuery = useQuery(nonconformityDetailQuery(access, nonconformityId));
  useEffect(() => {
    const err = detailQuery.error;
    if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onAccessChange(err);
  }, [detailQuery.error, onAccessChange]);

  const detail = detailQuery.data;
  const nc = detail?.nonconformity;
  const fullHref = nonconformityHref(nonconformityId);

  return (
    <InfoDrawer
      title={nc?.title ?? "Corrective action"}
      subtitle={nc ? `NC-${nc.id} · Revision ${nc.revision}` : undefined}
      isOpen
      onClose={onClose}
      footer={nc ? (
        <>
          <Button
            label="Open full record"
            variant="secondary"
            href={fullHref}
            onClick={(event) => {
              event.preventDefault();
              onOpenFull(nc.id);
            }}
          />
          {operator && nc.status !== "closed" && (
            <Button
              label="Record effectiveness review"
              variant="primary"
              onClick={() => onReviewEffectiveness(nc.id)}
            />
          )}
        </>
      ) : undefined}
    >
      {detailQuery.isLoading && !detail ? (
        <VStack gap={3} role="status" aria-busy="true" aria-label="Loading corrective action">
          <Skeleton height="var(--spacing-6)" width="60%" />
          <Skeleton height="var(--spacing-10)" width="100%" />
          <Skeleton height="var(--spacing-12)" width="100%" />
        </VStack>
      ) : detailQuery.isError && !detail ? (
        <Banner
          status="error"
          role="alert"
          title="Could not load corrective action"
          description="It may not exist or may not be shared with you."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />}
        />
      ) : detail && nc ? (
        <VStack gap={4}>
          <NonconformityStatusText status={nc.status} />
          <MetadataList>
            <MetadataListItem label="Source">
              <Text>{NONCONFORMITY_SOURCE_LABELS[nc.sourceKind]}</Text>
            </MetadataListItem>
            <MetadataListItem label="Severity">
              <Text>{SEVERITY_LABELS[nc.severity]}</Text>
            </MetadataListItem>
            <MetadataListItem label="Owner">
              <Person person={nc.owner} inline />
            </MetadataListItem>
            <MetadataListItem label="Due date">
              {nc.status === "closed"
                ? <DateText value={nc.dueOn} />
                : <DueText date={nc.dueOn} state={nc.overdue ? "overdue" : "none"} />}
            </MetadataListItem>
            <MetadataListItem label="Effectiveness reviews">
              <Text hasTabularNumbers>{detail.effectivenessReviews.length}</Text>
            </MetadataListItem>
          </MetadataList>
          <Divider />
          <VStack gap={1}>
            <Heading level={3} accessibilityLevel={2}>Description</Heading>
            <WrittenText as="p">{nc.description}</WrittenText>
          </VStack>
          {nc.correctiveAction && (
            <VStack gap={1}>
              <Heading level={3} accessibilityLevel={2}>Corrective action</Heading>
              <WrittenText as="p">{nc.correctiveAction}</WrittenText>
            </VStack>
          )}
          <Divider />
          <VStack gap={1}>
            <Link href={nonconformityHref(nc.id, "details")} onClick={(event) => { event.preventDefault(); onOpenFull(nc.id); }}>
              Details and root cause
            </Link>
            <Link href={nonconformityHref(nc.id, "effectiveness")}>
              Effectiveness reviews · {detail.effectivenessReviews.length}
            </Link>
            <Link href={nonconformityHref(nc.id, "history")}>
              History · {detail.revisionCount} {detail.revisionCount === 1 ? "revision" : "revisions"}
            </Link>
          </VStack>
        </VStack>
      ) : null}
    </InfoDrawer>
  );
}

/** Nonconformities and corrective actions register table + peek (DESIGN.md pattern 1). */
export default function NonconformitiesSection({
  access,
  route,
  operator,
  onNavigate,
  onRecordNonconformity,
  onReviewEffectiveness,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  route: GovernanceRoute;
  operator: boolean;
  onNavigate: (next: Partial<GovernanceRoute>, replace?: boolean) => void;
  onRecordNonconformity: () => void;
  onReviewEffectiveness: (id: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const listQuery = useQuery(nonconformitiesQuery(access, route.status, route.source, route.before));
  useEffect(() => {
    const err = listQuery.error;
    if (err instanceof ApiError && (err.status === 401 || err.status === 403)) onAccessChange(err);
  }, [listQuery.error, onAccessChange]);

  const page = listQuery.data;
  const filtered = useMemo(() => {
    const items = page?.nonconformities ?? [];
    const term = route.q.trim().toLowerCase();
    if (!term) return items;
    return items.filter((item) => (
      item.title.toLowerCase().includes(term)
      || item.description.toLowerCase().includes(term)
      || (item.owner?.displayName ?? "").toLowerCase().includes(term)
    ));
  }, [page?.nonconformities, route.q]);

  const peekId = route.peek?.kind === "nonconformity" ? route.peek.id : null;
  const pageNumber = route.before ? 2 : 1;

  function openRow(nc: Nonconformity) {
    if (narrow) {
      onNavigate({ nonconformityId: nc.id, peek: null, tab: null });
    } else {
      onNavigate({ peek: { kind: "nonconformity", id: nc.id } });
    }
  }

  const columns: TableColumn<Nonconformity>[] = narrow
    ? [{
        key: "nonconformity",
        header: "Corrective action",
        width: proportional(1),
        renderCell: (nc) => (
          <VStack gap={1}>
            <Link
              href={nonconformityHref(nc.id)}
              onClick={(event) => {
                event.preventDefault();
                openRow(nc);
              }}
            >
              {nc.title}
            </Link>
            <Text type="supporting" color="secondary" className="oc-facts-line">
              <Fact>NC-{nc.id}</Fact>
              <Fact>{NONCONFORMITY_SOURCE_LABELS[nc.sourceKind]}</Fact>
              <Fact>{SEVERITY_LABELS[nc.severity]}</Fact>
              <Fact>{nc.owner?.displayName ?? "No owner"}</Fact>
            </Text>
            <HStack gap={3} vAlign="center" wrap="wrap">
              <NonconformityStatusText status={nc.status} />
              {nc.status === "closed"
                ? <DateText value={nc.dueOn} />
                : <DueText date={nc.dueOn} state={nc.overdue ? "overdue" : "none"} prefix="Due" />}
            </HStack>
          </VStack>
        ),
      }]
    : [
        {
          key: "title",
          header: "Nonconformity",
          width: proportional(2.5, { minWidth: 0 }),
          renderCell: (nc) => (
            <VStack gap={0.5}>
              <Link
                href={governanceHref({ section: "corrective-actions", peek: { kind: "nonconformity", id: nc.id } })}
                aria-current={peekId === nc.id ? "true" : undefined}
                onClick={(event) => {
                  event.preventDefault();
                  openRow(nc);
                }}
              >
                {nc.title}
              </Link>
              <Text type="supporting" color="secondary" className="oc-facts-line">
                <Fact>NC-{nc.id}</Fact>
                <Fact>{NONCONFORMITY_SOURCE_LABELS[nc.sourceKind]}</Fact>
                <Fact>{SEVERITY_LABELS[nc.severity]}</Fact>
              </Text>
            </VStack>
          ),
        },
        {
          key: "owner",
          header: "Owner",
          width: proportional(1.3, { minWidth: 0 }),
          renderCell: (nc) => <Person person={nc.owner} />,
        },
        {
          key: "status",
          header: "Status",
          width: proportional(1.2, { minWidth: 0 }),
          renderCell: (nc) => <NonconformityStatusText status={nc.status} />,
        },
        {
          key: "due",
          header: "Due date",
          width: proportional(1.2, { minWidth: 0 }),
          renderCell: (nc) => (
            nc.status === "closed"
              ? <DateText value={nc.dueOn} />
              : <DueText date={nc.dueOn} state={nc.overdue ? "overdue" : "none"} />
          ),
        },
      ];

  const hasFilters = Boolean(route.status || route.source || route.q.trim());

  return (
    <VStack gap={4}>
      <HStack gap={3} vAlign="center" wrap="wrap">
        <TextInput
          label="Search corrective actions"
          isLabelHidden
          placeholder="Search nonconformities or owners"
          type="search"
          value={route.q}
          onChange={(q) => onNavigate({ q, before: null }, true)}
          width={narrow ? "100%" : "min(100%, 20rem)"}
        />
        <Selector
          label="Status"
          isLabelHidden
          options={STATUS_OPTIONS}
          value={route.status}
          onChange={(value) => onNavigate({ status: value ?? "", before: null }, true)}
          width={narrow ? "100%" : "12rem"}
        />
        <Selector
          label="Source"
          isLabelHidden
          options={SOURCE_OPTIONS}
          value={route.source}
          onChange={(value) => onNavigate({ source: value ?? "", before: null }, true)}
          width={narrow ? "100%" : "13rem"}
        />
        <Text type="supporting" color="secondary" role="status" hasTabularNumbers>
          {page
            ? `Showing ${filtered.length} ${filtered.length === 1 ? "corrective action" : "corrective actions"} · newest first`
            : "Loading corrective actions"}
        </Text>
      </HStack>

      {listQuery.isError && (
        <Banner
          status="error"
          role="alert"
          title="Corrective actions could not be loaded"
          description={page ? "Showing the last loaded list." : undefined}
          endContent={<Button label="Retry" variant="secondary" onClick={() => void listQuery.refetch()} />}
        />
      )}

      {!page && listQuery.isLoading ? (
        <VStack gap={2} role="status" aria-busy="true" aria-label="Loading corrective actions">
          {[0, 1, 2].map((row) => <Skeleton key={row} width="100%" height="var(--spacing-10)" />)}
        </VStack>
      ) : filtered.length > 0 ? (
        <VStack gap={3}>
          <Table
            aria-label="Corrective actions"
            aria-busy={listQuery.isFetching}
            data={filtered}
            idKey="id"
            columns={columns}
            density="compact"
            dividers="rows"
            hasHover
            verticalAlign="middle"
          />
          {(route.before || page?.nextBefore) && (
            <Pagination
              variant="none"
              label="Corrective action pages"
              page={pageNumber}
              hasMore={Boolean(page?.nextBefore)}
              onChange={() => undefined}
              getPageHref={(target) => governanceHref({
                section: "corrective-actions",
                status: route.status,
                source: route.source,
                q: route.q,
                before: target < pageNumber ? null : (page?.nextBefore ?? null),
              })}
            />
          )}
        </VStack>
      ) : page && hasFilters ? (
        <EmptyState
          headingLevel={2}
          title="No corrective actions match"
          description="Change or clear the filters to see more corrective actions."
          actions={
            <Button
              label="Clear filters"
              variant="secondary"
              onClick={() => onNavigate({ status: "", source: "", q: "", before: null }, true)}
            />
          }
        />
      ) : page ? (
        <EmptyState
          headingLevel={2}
          title="No corrective actions recorded"
          description={operator
            ? "Record a nonconformity from an audit finding, engagement exception, incident, or failed check."
            : "Corrective actions selected in your audit engagements appear here."}
          actions={operator ? <Button label="Record nonconformity" variant="secondary" onClick={onRecordNonconformity} /> : undefined}
        />
      ) : null}

      {peekId && (
        <NonconformityPeek
          access={access}
          nonconformityId={peekId}
          operator={operator}
          onClose={() => onNavigate({ peek: null })}
          onOpenFull={(id) => onNavigate({ nonconformityId: id, peek: null, tab: null })}
          onReviewEffectiveness={(id) => {
            onNavigate({ peek: null }, true);
            onReviewEffectiveness(id);
          }}
          onAccessChange={onAccessChange}
        />
      )}
    </VStack>
  );
}
