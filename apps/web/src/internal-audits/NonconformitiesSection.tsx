import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { NO_OWNER_LABEL, Person, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { personName } from "../ui/personName";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import { NONCONFORMITY_SOURCE_LABELS, NONCONFORMITY_STATUS_LABELS, SEVERITY_LABELS } from "./constants";
import { governanceKeys, nonconformityDetailQuery, useGovernancePagedList } from "./queries";
import { governanceHref, nonconformityHref, type GovernanceRoute } from "./route";
import { NonconformityStatusText } from "./StatusBadges";
import { listNonconformities } from "./transport";
import type { Nonconformity, NonconformitySourceKind, NonconformityStatus } from "./types";

const STATUS_OPTIONS = (Object.keys(NONCONFORMITY_STATUS_LABELS) as NonconformityStatus[]).map((value) => ({
  value,
  label: NONCONFORMITY_STATUS_LABELS[value],
}));

const SOURCE_OPTIONS = (Object.keys(NONCONFORMITY_SOURCE_LABELS) as NonconformitySourceKind[]).map((value) => ({
  value,
  label: NONCONFORMITY_SOURCE_LABELS[value],
}));

function ownerLabel(nc: Nonconformity): string {
  return nc.owner ? personName(nc.owner) : nc.ownerMemberId ? UNKNOWN_MEMBER_LABEL : NO_OWNER_LABEL;
}

function matchesNonconformity(nc: Nonconformity, term: string): boolean {
  return nc.title.toLowerCase().includes(term)
    || nc.description.toLowerCase().includes(term)
    || ownerLabel(nc).toLowerCase().includes(term);
}

function NonconformityPeek({
  access,
  nonconformityId,
  canManageProgram,
  onClose,
  onOpenFull,
  onReviewEffectiveness,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  nonconformityId: string;
  canManageProgram: boolean;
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
          {canManageProgram && nc.status !== "closed" && (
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
          <MetadataList label={{ position: "top" }}>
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
  canManageProgram,
  canReadProgramRecords,
  onNavigate,
  onRecordNonconformity,
  onReviewEffectiveness,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  route: GovernanceRoute;
  canManageProgram: boolean;
  canReadProgramRecords: boolean;
  onNavigate: (next: Partial<GovernanceRoute>, replace?: boolean) => void;
  onRecordNonconformity: () => void;
  onReviewEffectiveness: (id: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const queryKey = useMemo(
    () => governanceKeys.nonconformityList(access, route.status, route.source),
    [access, route.status, route.source],
  );
  const readPage = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listNonconformities(access, { status: route.status, sourceKind: route.source, before }, signal).then((page) => ({
        items: page.nonconformities,
        nextBefore: page.nextBefore,
        total: page.total,
      })),
    [access, route.status, route.source],
  );
  const list = useGovernancePagedList({
    queryKey,
    readPage,
    pageNumber: route.page,
    searchTerm: route.q,
    matches: matchesNonconformity,
    onAccessChange,
  });

  const peekId = route.peek?.kind === "nonconformity" ? route.peek.id : null;

  function openRow(nc: Nonconformity) {
    if (narrow) {
      onNavigate({ nonconformityId: nc.id, revision: null, engagementId: null, peek: null, tab: null });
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
              <Fact>{SEVERITY_LABELS[nc.severity]}</Fact>
              <Fact>{ownerLabel(nc)}</Fact>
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
  const statusSummary = !list.loaded
    ? "Loading corrective actions"
    : list.isDraining
      ? (list.isSearching ? "Searching corrective actions" : "Loading corrective action page")
      : list.totalCount > list.items.length && list.rangeStart > 0
        ? `Showing ${list.rangeStart}–${list.rangeEnd} of ${list.totalCount} corrective actions · newest first`
        : `Showing ${list.totalCount} ${list.totalCount === 1 ? "corrective action" : "corrective actions"} · newest first`;

  return (
    <VStack gap={4}>
      <HStack gap={3} vAlign="center" wrap="wrap">
        <TextInput
          label="Search corrective actions"
          isLabelHidden
          placeholder="Search actions"
          type="search"
          value={route.q}
          onChange={(q) => onNavigate({ q, page: 1, before: null }, true)}
          width={narrow ? "100%" : undefined}
        />
        <MultiSelector
          label="Status"
          isLabelHidden
          placeholder="Any status"
          hasClear
          options={STATUS_OPTIONS}
          value={route.status ? [route.status] : []}
          onChange={(values) => onNavigate({ status: values[values.length - 1] ?? "", page: 1, before: null }, true)}
          width={narrow ? "100%" : undefined}
        />
        <MultiSelector
          label="Source"
          isLabelHidden
          placeholder="Any source"
          hasClear
          options={SOURCE_OPTIONS}
          value={route.source ? [route.source] : []}
          onChange={(values) => onNavigate({ source: values[values.length - 1] ?? "", page: 1, before: null }, true)}
          width={narrow ? "100%" : undefined}
        />
        <Text type="supporting" color="secondary" role="status" hasTabularNumbers>
          {statusSummary}
        </Text>
      </HStack>

      {list.status === "unavailable" ? (
        <Banner
          status="warning"
          role="alert"
          title="Corrective actions are not available in this workspace"
        />
      ) : (
        <>
          {list.status === "error" && (
            <Banner
              status="error"
              role="alert"
              title="Corrective actions could not be loaded"
              description={list.loaded ? "Showing the last loaded list." : undefined}
              endContent={<Button label="Retry" variant="secondary" onClick={list.retry} />}
            />
          )}

          {(!list.loaded && list.busy) || (list.isDraining && list.items.length === 0) ? (
            <VStack gap={2} role="status" aria-busy="true" aria-label="Loading corrective actions">
              {[0, 1, 2].map((row) => <Skeleton key={row} width="100%" height="var(--spacing-10)" />)}
            </VStack>
          ) : list.items.length > 0 ? (
            <VStack gap={3}>
              <Table
                aria-label="Corrective actions"
                aria-busy={list.busy}
                data={list.items}
                idKey="id"
                columns={columns}
                density="compact"
                dividers="rows"
                hasHover
                verticalAlign="middle"
              />
              {(route.page > 1 || list.hasMore) && (
                <Pagination
                  label="Corrective action pages"
                  page={route.page}
                  totalPages={list.totalPages}
                  isDisabled={list.busy}
                  onChange={(target) => onNavigate({ page: target })}
                />
              )}
            </VStack>
          ) : list.loaded && route.page > 1 && list.totalCount > 0 ? (
            <EmptyState
              isCompact
              headingLevel={2}
              title="No corrective actions on this page"
              description="The register changed since this page was read."
              actions={<Button label="Go to first page" variant="secondary" onClick={() => onNavigate({ page: 1 })} />}
            />
          ) : list.loaded && hasFilters ? (
            <EmptyState
              headingLevel={2}
              title="No corrective actions match"
              description="Change or clear the filters to see more corrective actions."
              actions={
                <Button
                  label="Clear filters"
                  variant="secondary"
                  onClick={() => onNavigate({ status: "", source: "", q: "", page: 1, before: null }, true)}
                />
              }
            />
          ) : list.loaded ? (
            <EmptyState
              headingLevel={2}
              title="No corrective actions recorded"
              description={canManageProgram
                ? "Record a nonconformity from an audit finding, engagement exception, incident, or failed check."
                : canReadProgramRecords
                  ? "Corrective actions selected in your audit engagements appear here."
                  : "Corrective actions assigned to you appear here."}
              actions={canManageProgram ? <Button label="Record nonconformity" variant="secondary" onClick={onRecordNonconformity} /> : undefined}
            />
          ) : null}
        </>
      )}

      {peekId && (
        <NonconformityPeek
          access={access}
          nonconformityId={peekId}
          canManageProgram={canManageProgram}
          onClose={() => onNavigate({ peek: null })}
          onOpenFull={(id) => onNavigate({ nonconformityId: id, revision: null, engagementId: null, peek: null, tab: null })}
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
