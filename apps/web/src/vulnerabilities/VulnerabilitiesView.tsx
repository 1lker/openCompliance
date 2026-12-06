import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Selector } from "@astryxdesign/core/Selector";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { PageHeaderActions, PageHeaderMenu } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { Person, personName } from "../ui/Person";
import { Region } from "../ui/Region";
import {
  severityLabels,
  sourceLabels,
  statusLabels,
  timelinessLabels,
  VULNERABILITY_SEVERITIES,
  VULNERABILITY_SOURCES,
  VULNERABILITY_STATUSES,
  VULNERABILITY_TIMELINESS_FILTERS,
} from "./labels";
import {
  buildVulnerabilityRegisterSearch,
  hasActiveVulnerabilityFilters,
  parseVulnerabilityRegisterRoute,
  serializeRegisterFrom,
  vulnerabilityFullRecordHref,
  vulnerabilityRegisterHref,
  type VulnerabilityRegisterRoute,
} from "./route";
import {
  VulnerabilityDueCell,
  VulnerabilitySeverityText,
  VulnerabilityStatusText,
} from "./status";
import type {
  Vulnerability,
  VulnerabilityClosureAction,
  VulnerabilityListFilters,
  VulnerabilitySeverity,
  VulnerabilitySource,
  VulnerabilityStatus,
  VulnerabilitySummary,
  VulnerabilityTimeliness,
} from "./types";
import { useVulnerabilityList, useVulnerabilityPolicy } from "./useVulnerabilities";
import { VulnerabilityClosureDrawers } from "./VulnerabilityClosureDrawers";
import { VulnerabilityFormDrawer } from "./VulnerabilityFormDrawer";
import { VulnerabilityImportDrawer } from "./VulnerabilityImportDrawer";
import { VulnerabilityPeek } from "./VulnerabilityPeek";
import { VulnerabilityPolicyDrawer } from "./VulnerabilityPolicyDrawer";

/** DESIGN.md 4.8: stacked rows below 640 px, desktop columns at 640 px and up. */
const STACKED_QUERY = "(width < 40rem)";
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

function dateInputValue(value: string | undefined): DateInputProps["value"] {
  return value && ISO_DATE.test(value) ? (value as DateInputProps["value"]) : undefined;
}

const STATUS_OPTIONS = VULNERABILITY_STATUSES.map((value) => ({ value, label: statusLabels[value] }));
const SEVERITY_OPTIONS = VULNERABILITY_SEVERITIES.map((value) => ({ value, label: severityLabels[value] }));
const SOURCE_OPTIONS = VULNERABILITY_SOURCES.map((value) => ({ value, label: sourceLabels[value] }));
const TIMELINESS_OPTIONS = VULNERABILITY_TIMELINESS_FILTERS.map((value) => ({ value, label: timelinessLabels[value] }));

function SummaryStrip({
  summary,
  route,
  stacked,
}: {
  summary: VulnerabilitySummary;
  route: VulnerabilityRegisterRoute;
  stacked: boolean;
}) {
  const filterHref = (patch: Partial<VulnerabilityListFilters>) =>
    vulnerabilityRegisterHref({
      filters: { ...route.filters, ...patch },
      before: null,
      page: 1,
      peekId: null,
    });

  const items = (
    <>
      <MetadataListItem label="Open">
        <Link
          href={filterHref({ status: "open", timeliness: undefined })}
          aria-label={`Open: ${summary.open}`}
          hasUnderline
        >
          {summary.open}
        </Link>
      </MetadataListItem>
      <MetadataListItem label="Open past due">
        <Link
          href={filterHref({ timeliness: "open_past_due", status: undefined })}
          aria-label={`Open past due: ${summary.openPastDue}`}
          hasUnderline
        >
          {summary.openPastDue}
        </Link>
      </MetadataListItem>
      <MetadataListItem label="Fixed on time">
        <Link
          href={filterHref({ timeliness: "on_time", status: undefined })}
          aria-label={`Fixed on time: ${summary.fixedOnTime}`}
          hasUnderline
        >
          {summary.fixedOnTime}
        </Link>
      </MetadataListItem>
      <MetadataListItem label="Fixed late">
        <Link
          href={filterHref({ timeliness: "late", status: undefined })}
          aria-label={`Fixed late: ${summary.fixedLate}`}
          hasUnderline
        >
          {summary.fixedLate}
        </Link>
      </MetadataListItem>
      <MetadataListItem label="Accepted">
        <Link
          href={filterHref({ status: "accepted", timeliness: undefined })}
          aria-label={`Accepted: ${summary.accepted}`}
          hasUnderline
        >
          {summary.accepted}
        </Link>
      </MetadataListItem>
    </>
  );

  return (
    <Panel layout="padded" aria-label="Vulnerability summary">
      {stacked
        ? <MetadataList label={{ position: "start" }}>{items}</MetadataList>
        : <MetadataList orientation="horizontal">{items}</MetadataList>}
    </Panel>
  );
}

/**
 * DESIGN.md pattern 1 (register list with URL-backed filters, cursor pagination, and record peek).
 */
export default function VulnerabilitiesView({
  access,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const stacked = useMediaQuery(STACKED_QUERY);
  const operator = access.role === "operator";
  const route = useMemo(() => parseVulnerabilityRegisterRoute(search), [search]);
  const [searchDraft, setSearchDraft] = useState(route.filters.q ?? "");

  // Keep search input synchronized with Back/Forward URL changes.
  useEffect(() => {
    setSearchDraft(route.filters.q ?? "");
  }, [route.filters.q]);

  // Remember cursors for visited pages under the current filter key so Previous works across page 3 -> 2 -> 1.
  const filterKey = useMemo(() => JSON.stringify(route.filters), [route.filters]);
  const pageCursorsRef = useRef<{ filterKey: string; byPage: Map<number, string | null> }>({
    filterKey,
    byPage: new Map([[1, null]]),
  });
  if (pageCursorsRef.current.filterKey !== filterKey) {
    pageCursorsRef.current = { filterKey, byPage: new Map([[1, null]]) };
  }
  pageCursorsRef.current.byPage.set(route.page, route.before);

  const list = useVulnerabilityList(access, route.filters, route.before, onAccessChange);
  // Read workspace policy on demand when the create or policy drawer opens.
  const [formModal, setFormModal] = useState<"create" | Vulnerability | null>(null);
  const [policyOpen, setPolicyOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [closureAction, setClosureAction] = useState<VulnerabilityClosureAction | null>(null);
  const policyQuery = useVulnerabilityPolicy(access, operator && (formModal !== null || policyOpen));

  const pageData = list.data;
  const rows = pageData?.vulnerabilities ?? [];
  const nextBefore = list.current?.nextBefore ?? null;
  const hasFilters = hasActiveVulnerabilityFilters(route.filters);
  const fromSearch = useMemo(() => serializeRegisterFrom(route), [route]);

  const navigateRoute = (next: VulnerabilityRegisterRoute, replace: boolean) => {
    onNavigateSearch(buildVulnerabilityRegisterSearch(next), { replace });
  };

  const updateFilters = (patch: Partial<VulnerabilityListFilters>) => {
    const merged: VulnerabilityListFilters = { ...route.filters, ...patch };
    navigateRoute({ filters: merged, before: null, page: 1, peekId: null }, true);
  };

  const clearFilters = () => {
    setSearchDraft("");
    navigateRoute({ filters: {}, before: null, page: 1, peekId: null }, true);
  };

  const openPeek = (id: string, replace = false) => {
    navigateRoute({ ...route, peekId: id }, replace);
  };

  const closePeek = () => {
    navigateRoute({ ...route, peekId: null }, false);
  };

  const getPageHref = (targetPage: number): string => {
    if (targetPage <= 1) {
      return vulnerabilityRegisterHref({ filters: route.filters, before: null, page: 1, peekId: null });
    }
    if (targetPage > route.page && nextBefore) {
      return vulnerabilityRegisterHref({ filters: route.filters, before: nextBefore, page: targetPage, peekId: null });
    }
    const knownCursor = pageCursorsRef.current.byPage.get(targetPage) ?? null;
    if (knownCursor) {
      return vulnerabilityRegisterHref({ filters: route.filters, before: knownCursor, page: targetPage, peekId: null });
    }
    return vulnerabilityRegisterHref({ filters: route.filters, before: null, page: 1, peekId: null });
  };

  const peekIndex = route.peekId ? rows.findIndex((item) => item.id === route.peekId) : -1;
  const previousId = peekIndex > 0 ? rows[peekIndex - 1]?.id ?? null : null;
  const nextId = peekIndex >= 0 && peekIndex < rows.length - 1 ? rows[peekIndex + 1]?.id ?? null : null;
  const peekListed = peekIndex >= 0 ? rows[peekIndex] : undefined;

  const modalActive = formModal !== null || policyOpen || importOpen || closureAction !== null;

  const headerActions = operator ? (
    <PageHeaderActions>
      <Button
        label="Import CSV"
        variant="secondary"
        onClick={() => setImportOpen(true)}
      />
      <Button
        label="Add vulnerability"
        variant="primary"
        onClick={() => setFormModal("create")}
      />
      <PageHeaderMenu
        label="More vulnerability register actions"
        items={[
          { label: "Deadline policy", onClick: () => setPolicyOpen(true) },
        ]}
      />
    </PageHeaderActions>
  ) : null;

  const rowMenuItems = (item: Vulnerability) => {
    const editable = item.status === "open" || item.status === "in_progress";
    return [
      {
        label: "Open full record",
        onClick: () => {
          onNavigateSearch(
            `?view=vulnerabilities&vulnerability=${encodeURIComponent(item.id)}${fromSearch ? `&from=${encodeURIComponent(fromSearch)}` : ""}`,
          );
        },
      },
      ...(editable ? [
        { label: "Edit details", onClick: () => setFormModal(item) },
        { label: "Change owner", onClick: () => setClosureAction({ kind: "change_owner", vulnerability: item }) },
        { type: "divider" as const },
        { label: "Mark fixed", onClick: () => setClosureAction({ kind: "fix", vulnerability: item }) },
        { label: "Propose acceptance", onClick: () => setClosureAction({ kind: "propose_acceptance", vulnerability: item }) },
        { label: "Propose false positive", onClick: () => setClosureAction({ kind: "propose_false_positive", vulnerability: item }) },
      ] : [
        { type: "divider" as const },
        { label: "Reopen vulnerability", onClick: () => setClosureAction({ kind: "reopen", vulnerability: item }) },
      ]),
    ];
  };

  const columns: TableColumn<Vulnerability>[] = stacked ? [
    {
      key: "vulnerability",
      header: "Vulnerability",
      width: proportional(1),
      renderCell: (item) => {
        // DESIGN.md 1.2: below 640 px a heavy record title links straight to its full page.
        const recordHref = vulnerabilityFullRecordHref(item.id, { from: fromSearch });
        return (
          <VStack gap={1}>
            <Link href={recordHref} hasUnderline>{item.title}</Link>
            <Text type="supporting" color="secondary" className="oc-facts-line">
              <Fact>{severityLabels[item.severity]}</Fact>
              <Fact><bdi>{personName(item.owner)}</bdi></Fact>
              {item.affectedScope && <Fact>{item.affectedScope.name}</Fact>}
            </Text>
            <HStack gap={3} wrap="wrap" vAlign="center">
              <VulnerabilityStatusText status={item.status} />
              <VulnerabilityDueCell vulnerability={item} />
            </HStack>
          </VStack>
        );
      },
    },
  ] : [
    {
      key: "vulnerability",
      header: "Vulnerability",
      width: proportional(3, { minWidth: 168 }),
      renderCell: (item) => {
        const peekHref = vulnerabilityRegisterHref({ ...route, peekId: item.id });
        const isCurrent = route.peekId === item.id;
        return (
          <VStack gap={0.5}>
            <Link
              href={peekHref}
              hasUnderline
              aria-current={isCurrent ? "true" : undefined}
              onClick={(event) => {
                if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
                event.preventDefault();
                openPeek(item.id, false);
              }}
            >
              {item.title}
            </Link>
            <Text type="supporting" color="secondary" className="oc-facts-line">
              <Fact>{sourceLabels[item.source]}</Fact>
              {item.affectedScope && <Fact>{item.affectedScope.name}</Fact>}
              {item.scannerName && <Fact>{item.scannerName}</Fact>}
            </Text>
          </VStack>
        );
      },
    },
    {
      key: "severity",
      header: "Severity",
      width: pixel(88),
      renderCell: (item) => <VulnerabilitySeverityText vulnerability={item} />,
    },
    {
      key: "owner",
      header: "Owner",
      width: proportional(1.5, { minWidth: 112 }),
      renderCell: (item) => <Person person={item.owner} operator={item.ownerActive} />,
    },
    {
      key: "status",
      header: "Status",
      width: pixel(96),
      renderCell: (item) => <VulnerabilityStatusText status={item.status} />,
    },
    {
      key: "deadline",
      header: "Deadline",
      width: proportional(1.8, { minWidth: 132 }),
      renderCell: (item) => <VulnerabilityDueCell vulnerability={item} />,
    },
    ...(operator ? [{
      key: "actions",
      header: "",
      width: pixel(44),
      renderCell: (item: Vulnerability) => (
        <MoreMenu
          label={`More actions for ${item.title}`}
          size="sm"
          alignment="end"
          items={rowMenuItems(item)}
        />
      ),
    }] : []),
  ];

  const countText = pageData
    ? `${rows.length} ${rows.length === 1 ? "vulnerability" : "vulnerabilities"} shown · ${pageData.summary.total} total`
    : undefined;

  if (list.unavailable) {
    return (
      <Banner
        status="warning"
        role="alert"
        title={<Heading level={2}>Vulnerabilities unavailable</Heading>}
        description="Could not confirm workspace access for vulnerabilities."
        endContent={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
      />
    );
  }

  return (
    <VStack gap={5}>
      {headerActions}

      {pageData && (
        <SummaryStrip summary={pageData.summary} route={route} stacked={stacked} />
      )}

      <Region
        title="Recorded vulnerabilities"
        meta={countText}
        actions={hasFilters ? <Button label="Clear filters" variant="secondary" onClick={clearFilters} /> : undefined}
      >
        <VStack gap={3}>
          <VStack gap={2}>
            <HStack gap={2} wrap="wrap" vAlign="end">
              <TextInput
                label="Search"
                type="search"
                startIcon="search"
                hasClear
                placeholder="Title, CVE, or key"
                value={searchDraft}
                onChange={(value) => {
                  setSearchDraft(value);
                  if (value === "") updateFilters({ q: undefined });
                }}
                onEnter={() => updateFilters({ q: searchDraft.trim() || undefined })}
                width="min(100%, 16rem)"
              />
              <Selector
                label="Status"
                value={route.filters.status ?? null}
                options={STATUS_OPTIONS}
                placeholder="Any status"
                hasClear
                onChange={(value) => updateFilters({ status: (value as VulnerabilityStatus | null) ?? undefined })}
              />
              <Selector
                label="Severity"
                value={route.filters.severity ?? null}
                options={SEVERITY_OPTIONS}
                placeholder="Any severity"
                hasClear
                onChange={(value) => updateFilters({ severity: (value as VulnerabilitySeverity | null) ?? undefined })}
              />
              <Selector
                label="Source"
                value={route.filters.source ?? null}
                options={SOURCE_OPTIONS}
                placeholder="Any source"
                hasClear
                onChange={(value) => updateFilters({ source: (value as VulnerabilitySource | null) ?? undefined })}
              />
              <Selector
                label="Timeliness"
                value={route.filters.timeliness ?? null}
                options={TIMELINESS_OPTIONS}
                placeholder="Any timeliness"
                hasClear
                onChange={(value) => updateFilters({ timeliness: (value as VulnerabilityTimeliness | null) ?? undefined })}
              />
            </HStack>
            <HStack gap={2} wrap="wrap" vAlign="end">
              <DateField
                label="Found from (UTC)"
                value={dateInputValue(route.filters.foundFrom)}
                onChange={(value) => updateFilters({ foundFrom: value || undefined })}
              />
              <DateField
                label="Found to (UTC)"
                value={dateInputValue(route.filters.foundTo)}
                onChange={(value) => updateFilters({ foundTo: value || undefined })}
              />
            </HStack>
          </VStack>

          {list.failure && pageData && (
            <Banner
              status="warning"
              role="status"
              title={<Heading level={3}>Could not refresh vulnerabilities</Heading>}
              description={list.loadedAt ? (
                <>
                  Showing the last loaded list from{" "}
                  <DateText value={new Date(list.loadedAt).toISOString()} withTime />.
                </>
              ) : "Showing the last loaded list."}
              endContent={<Button label="Retry" variant="secondary" onClick={list.retry} />}
            />
          )}

          {!pageData && list.failure ? (
            <Banner
              status="error"
              role="alert"
              title={<Heading level={3}>Could not load vulnerabilities</Heading>}
              description="Try loading the vulnerability register again."
              endContent={<Button label="Retry" variant="secondary" onClick={list.retry} />}
            />
          ) : !pageData ? (
            <VStack gap={2} role="status" aria-busy="true" aria-label="Loading vulnerabilities">
              {[0, 1, 2, 3].map((row) => <Skeleton key={row} width="100%" height="var(--spacing-10)" />)}
            </VStack>
          ) : rows.length > 0 ? (
            <VStack gap={3} className="oc-whole-times">
              <Table
                aria-label="Vulnerabilities"
                data={rows}
                idKey="id"
                density="compact"
                dividers="rows"
                hasHover
                verticalAlign="middle"
                columns={columns}
              />
              {(route.page > 1 || nextBefore !== null) && (
                <Pagination
                  variant="none"
                  label="Vulnerability pages"
                  page={route.page}
                  hasMore={nextBefore !== null}
                  onChange={() => undefined}
                  getPageHref={getPageHref}
                  isDisabled={!list.settled}
                />
              )}
            </VStack>
          ) : hasFilters ? (
            <Panel layout="padded">
              <EmptyState
                headingLevel={3}
                title="No vulnerabilities match"
                description="Adjust or clear the active filters to see recorded vulnerabilities."
                actions={<Button label="Clear filters" variant="secondary" onClick={clearFilters} />}
              />
            </Panel>
          ) : (
            <Panel layout="padded">
              <EmptyState
                headingLevel={3}
                title="No vulnerabilities recorded"
                description={operator
                  ? "Add a vulnerability manually or import a scanner CSV report to track remediation against policy deadlines."
                  : "Vulnerabilities selected in your audit engagements appear here."}
                actions={operator
                  ? <Button label="Add vulnerability" variant="secondary" onClick={() => setFormModal("create")} />
                  : undefined}
              />
            </Panel>
          )}
        </VStack>
      </Region>

      <VulnerabilityPeek
        access={access}
        vulnerabilityId={modalActive ? null : route.peekId}
        listed={peekListed}
        fromSearch={fromSearch}
        previousId={previousId}
        nextId={nextId}
        keyboardPaused={modalActive}
        onSelectSibling={(id) => openPeek(id, true)}
        onClose={closePeek}
        onEdit={(vulnerability) => setFormModal(vulnerability)}
        onClosureAction={(action) => setClosureAction(action)}
        onAccessChange={onAccessChange}
      />

      {operator && (
        <>
          <VulnerabilityFormDrawer
            access={access}
            vulnerability={formModal === "create" ? null : formModal}
            policy={policyQuery.data?.policy ?? null}
            isOpen={formModal !== null}
            onClose={() => setFormModal(null)}
            onSaved={(saved, mode) => {
              setFormModal(null);
              list.patchVulnerabilityInLists(saved);
              list.invalidateLists();
              if (mode === "create" && !stacked) openPeek(saved.id, false);
            }}
            onAccessChange={onAccessChange}
          />

          <VulnerabilityClosureDrawers
            access={access}
            action={closureAction}
            onClose={() => setClosureAction(null)}
            onUpdated={({ vulnerability: updated }) => {
              setClosureAction(null);
              list.patchVulnerabilityInLists(updated);
              list.invalidateLists();
            }}
            onAccessChange={onAccessChange}
          />

          <VulnerabilityPolicyDrawer
            access={access}
            isOpen={policyOpen}
            onClose={() => setPolicyOpen(false)}
            onSaved={() => setPolicyOpen(false)}
            onAccessChange={onAccessChange}
          />

          <VulnerabilityImportDrawer
            access={access}
            isOpen={importOpen}
            onClose={() => setImportOpen(false)}
            onImported={() => {
              list.invalidateLists();
            }}
            onAccessChange={onAccessChange}
          />
        </>
      )}
    </VStack>
  );
}
