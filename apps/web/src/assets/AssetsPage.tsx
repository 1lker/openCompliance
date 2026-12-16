import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import type { ApiError, WorkspaceAccess } from "../api";
import { connectorsViewTabs } from "../connectors/ConnectorsShell";
import { personInSentence } from "../program-scope/ScopeRecords";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  ActionLink,
  ContentStack,
  CursorPagination,
  FilterBar,
  FilterSelector,
  InlineFacts,
  Notice,
  Page,
  PageFailure,
  RegisterTable,
  RowSummary,
} from "../ui/layout";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { PersonFact } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { RecordSystemDrawer } from "./RecordSystemDrawer";
import { useAssetList } from "./queries";
import {
  assetHref,
  assetsHref,
  buildAssetsSearch,
  hasAssetFilters,
  parseAssetsRoute,
  type AssetsRoute,
} from "./route";
import {
  ASSET_ATTENTIONS,
  ASSET_KINDS,
  ASSET_PAGE_SIZE,
  ASSET_STATES,
  attentionLabels,
  kindLabels,
  kindPluralLabels,
  sourceLabel,
  stateLabels,
  type Asset,
  type AssetAttention,
  type AssetCounts,
  type AssetKind,
  type AssetState,
  scopeText,
} from "./transport";

const ALL = "all";
const FIRST_PAGE = { page: 1 } as const;

const kindCount: Record<AssetKind, keyof AssetCounts> = {
  repository: "repositories",
  account: "accounts",
  device: "devices",
  system: "systems",
};

const attentionCount: Record<AssetAttention, keyof AssetCounts> = {
  unowned: "unowned",
  unscoped: "unscoped",
  review_due: "reviewDue",
};

/** What an asset is and where it comes from, in two words: `GitHub repository`, or `System` for one recorded by hand. */
export function assetKindText(asset: Pick<Asset, "kind" | "provider">): string {
  const source = sourceLabel(asset);
  return source ? `${source} ${kindLabels[asset.kind].toLowerCase()}` : kindLabels[asset.kind];
}

export function AssetStateText({ state }: { state: AssetState }) {
  return <LifecycleText kind="asset" state={state} />;
}

function RowDate({ asset }: { asset: Asset }) {
  if (!asset.provider && asset.reviewDueOn) {
    if (asset.reviewOverdue) return <DueText date={asset.reviewDueOn} state="overdue" size="supporting" />;
    return <>Review <DateText value={asset.reviewDueOn} /></>;
  }
  return <>Seen <DateText value={asset.lastSeenAt} /></>;
}

/**
 * The asset inventory (`/connectors/assets`): DESIGN.md pattern 1, a register under the Connectors tabs. One column of
 * two-line rows: the name with its state when it is not active, over what it is, its owner and its scope entry; the
 * search and the kind, state and decision filters, each option with its count, at the end of the tabs row.
 */
export function AssetsPage({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation();
  const narrow = useIsNarrow();
  const route = parseAssetsRoute(search);
  const list = useAssetList(access, route, onAccessChange);
  const page = list.data;
  const assets = page?.assets ?? [];
  const filtered = hasAssetFilters(route);

  const navigate = (next: AssetsRoute, replace = true) =>
    onNavigateSearch(buildAssetsSearch(next), replace ? { replace: true, settled: true } : undefined);

  const searchBox = useDebouncedSearch(route.q, (q) => navigate({ ...route, q, ...FIRST_PAGE }), {
    discardOn: String(route.page),
  });

  const updateFilters = (patch: Partial<AssetsRoute>) => {
    const q = "q" in patch ? (patch.q ?? "") : searchBox.takeCommittedDraft();
    if ("q" in patch) searchBox.reset(q);
    navigate({ ...route, ...patch, q, ...FIRST_PAGE });
  };

  const counts = page?.counts;
  const countLabel = (count: number | undefined) => (count === undefined ? undefined : count.toLocaleString("en"));
  const countText = page
    ? filtered
      ? `${page.matching.toLocaleString("en")} of ${page.counts.total.toLocaleString("en")} assets`
      : `${page.matching.toLocaleString("en")} ${page.matching === 1 ? "asset" : "assets"}`
    : undefined;

  const filterBar = (
    <FilterBar
      label="Filter assets"
      count={narrow && countText ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : countText}
    >
      <TextInput
        label="Search assets"
        isLabelHidden
        placeholder="Search by name"
        type="search"
        enterKeyHint="search"
        value={searchBox.draft}
        onChange={searchBox.onChange}
        onKeyDown={searchBox.onKeyDown}
      />
      <FilterSelector
        label="Kind"
        isLabelHidden
        defaultValue={ALL}
        value={route.kind ?? ALL}
        options={[
          { value: ALL, label: "All kinds" },
          ...ASSET_KINDS.map((kind) => ({
            value: kind,
            label: kindPluralLabels[kind],
            description: countLabel(counts?.[kindCount[kind]]),
          })),
        ]}
        onChange={(value) => updateFilters({ kind: (ASSET_KINDS as readonly string[]).includes(value) ? value as AssetKind : null })}
      />
      <FilterSelector
        label="State"
        isLabelHidden
        defaultValue={ALL}
        value={route.state ?? ALL}
        options={[
          { value: ALL, label: "All states" },
          ...ASSET_STATES.map((state) => ({
            value: state,
            label: stateLabels[state],
            description: state === "not_seen" ? countLabel(counts?.notSeen) : undefined,
          })),
        ]}
        onChange={(value) => updateFilters({ state: (ASSET_STATES as readonly string[]).includes(value) ? value as AssetState : null })}
      />
      <FilterSelector
        label="Needs a decision"
        isLabelHidden
        defaultValue={ALL}
        value={route.attention ?? ALL}
        options={[
          { value: ALL, label: "Any decision" },
          ...ASSET_ATTENTIONS.map((attention) => ({
            value: attention,
            label: attentionLabels[attention],
            description: countLabel(counts?.[attentionCount[attention]]),
          })),
        ]}
        onChange={(value) => updateFilters({
          attention: (ASSET_ATTENTIONS as readonly string[]).includes(value) ? value as AssetAttention : null,
        })}
      />
    </FilterBar>
  );

  const showFilters = filtered || route.page > 1 || Boolean(page && page.counts.total + page.matching > 0);

  function sourceFacts(asset: Asset) {
    if (asset.provider !== "aws") return [assetKindText(asset)];
    const { service, region, ownerTag, ownerTagUnreadable }: Record<string, unknown> = asset.details;
    const type = service === "RDS cluster" ? t("awsInventory.cluster") : service;
    return [
      typeof type === "string" ? t("awsInventory.service", { service: type }) : assetKindText(asset),
      typeof region === "string" && region,
      typeof ownerTag === "string" && ownerTag.trim()
        ? t("awsInventory.owner", { owner: ownerTag })
        : t(ownerTagUnreadable ? "awsInventory.unreadable" : "awsInventory.untagged"),
    ];
  }

  const columns: TableColumn<Asset>[] = [{
    key: "asset",
    header: "Asset",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (asset) => (
      <RowSummary
        title={<Link href={assetHref(asset.id, route)}>{asset.name}</Link>}
        status={asset.state === "active" ? undefined : <AssetStateText state={asset.state} />}
        meta={(
          <InlineFacts
            items={[
              ...sourceFacts(asset),
              asset.owner
                ? personInSentence(asset.owner)
                : asset.provider === "aws"
                  ? !narrow && t("awsInventory.unassigned")
                  : <PersonFact key="owner" person={null} open={asset.state === "active"} />,
              (asset.provider !== "aws" || !narrow) && scopeText(asset),
            ]}
          />
        )}
        date={<RowDate asset={asset} />}
      />
    ),
  }];

  const hasMore = page?.nextOffset !== null && page?.nextOffset !== undefined;
  const pageCount = page ? Math.max(1, Math.ceil(page.matching / ASSET_PAGE_SIZE)) : route.page;

  const notice = list.isError ? (
    <PageFailure
      kind={page ? "refresh" : "load"}
      announcement="alert"
      title={page ? "Assets could not be refreshed." : "Assets could not be loaded."}
      description={page ? "Showing the last loaded list." : undefined}
      onRetry={list.retry}
    />
  ) : (!route.kind || route.kind === "system") && page?.syncs?.some((sync) => sync.provider === "aws" && !sync.complete) ? (
    <Notice status="warning" title={t("awsInventory.partial")} description={t("awsInventory.retry")} />
  ) : undefined;

  const closeDrawer = () => navigate({ ...route, openRecord: false });

  return (
    <PageHostProvider areaTabs={connectorsViewTabs(access, "assets", showFilters ? filterBar : undefined)}>
      <Page
        type="register"
        primaryAction={(
          <Button label="Add system" variant="primary" onClick={() => navigate({ ...route, openRecord: true }, false)} />
        )}
        notice={notice}
        overlays={(
          <RecordSystemDrawer
            access={access}
            isOpen={route.openRecord}
            onClose={closeDrawer}
            onRecorded={(detail) => onNavigateSearch(
              `?view=assets&asset=${encodeURIComponent(detail.asset.id)}`,
              // Back returns to the list, not to an empty Add system drawer.
              { replace: true },
            )}
            onAccessChange={onAccessChange}
          />
        )}
      >
        <ContentStack>
          {!page && list.isLoading ? (
            <RegionSkeleton label="Loading assets" rows={5} />
          ) : assets.length > 0 ? (
            <RegisterTable
              kind="records"
              aria-label="Assets"
              aria-busy={list.isFetching}
              data={assets}
              idKey="id"
              columns={columns}
              isOneColumnList
              pagination={route.page > 1 || hasMore ? (
                <CursorPagination
                  label="Asset pages"
                  page={route.page}
                  hasMore={hasMore}
                  onChange={() => undefined}
                  getPageHref={(target) => assetsHref({ ...route, openRecord: false, page: Math.min(Math.max(target, 1), pageCount) })}
                />
              ) : undefined}
            />
          ) : page && route.page > 1 && page.matching > 0 ? (
            <EmptyState
              isCompact
              headingLevel={2}
              title="No assets on this page"
              description="The inventory changed since this page was read."
              actions={<ActionLink href={assetsHref({ ...route, openRecord: false, ...FIRST_PAGE })} label="Go to the first page" />}
            />
          ) : page && filtered ? (
            <EmptyState
              headingLevel={2}
              title="No assets match"
              description="Change or clear the search or filters to see more."
              actions={(
                <Button
                  label="Clear filters"
                  variant="secondary"
                  onClick={() => updateFilters({ q: "", kind: null, state: null, attention: null })}
                />
              )}
            />
          ) : page && (
            <EmptyState
              headingLevel={2}
              title="No assets yet"
              description={t("awsInventory.empty")}
            />
          )}
        </ContentStack>
      </Page>
    </PageHostProvider>
  );
}

export default AssetsPage;
