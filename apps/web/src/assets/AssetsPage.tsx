import { Icon } from "@astryxdesign/core/Icon";
import { i18n } from "../i18n";
import { overflowLabels, formatCount, translate } from "../i18n/incidents-actions-registers";
import { Trans, useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ApiError as ApiRequestError, isAuthError } from "../shared/apiError";
import { saveBlob } from "../shared/download";
import { EXPORT_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import type { OwnerBatchRegister } from "../controls/BulkReassignOwnerDialog";
import { SCOPE_CHANGE } from "../controls/ownerBatch";
import type { OwnerBatchOutcome } from "../controls/ownerBatchTransport";
import { ControlScopeError } from "../controls/transport";
import { useOwnerBatchSelection } from "../controls/useOwnerBatchSelection";
import { connectorsViewTabs } from "../connectors/ConnectorsShell";
import { personInSentence } from "../program-scope/ScopeRecords";
import { RegisterImportDrawer } from "../register-import/RegisterImportDrawer";
import { useIsAutoHeightViewport, useIsNarrow } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  ActionLink,
  ContentStack,
  FilterBar,
  FilterSelector,
  InlineFacts,
  NarrowFilters,
  Notice,
  Page,
  PageFailure,
  RegisterTable,
  RowSummary,
  SelectionToolbarSlot,
  TightStack,
} from "../ui/layout";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { Mark } from "../ui/marks/Mark";
import { PageHeaderMenu } from "../ui/PageHeader";
import { PersonFact } from "../ui/Person";
import { PersonCell } from "../ui/layout/RowFacts";
import { RegionSkeleton, SearchFacetsSkeleton } from "../ui/states/PageSkeleton";
import { Pager } from "../ui/states/Pager";
import { DueText } from "../ui/status/DueText";
import { StatusMark } from "../ui/status/StatusMark";
import { RegisterLifecycle } from "../i18n/RegisterLifecycle";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { AssetScopeDialog } from "./AssetScopeDialog";
import { RecordSystemDrawer } from "./RecordSystemDrawer";
import { assetKeys, useAssetList } from "./queries";
import { EmptyState as OcEmptyState } from "../ui/states";
import {
  assetHref,
  assetsHref,
  buildAssetsSearch,
  assetFilterCount,
  hasAssetFilters,
  parseAssetsRoute,
  type AssetsRoute,
} from "./route";
import {
  ASSET_ATTENTIONS,
  ASSET_KINDS,
  ASSET_PAGE_SIZE,
  ASSET_STATES,
  ASSET_TYPES,
  MANUAL_SOURCE,
  attentionLabels,
  kindLabels,
  kindPluralLabels,
  exportAssets,
  isCloudSystem,
  providerLabel,
  reassignAssetOwners,
  sourceLabel,
  typeLabels,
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

/** A region and an account belong to one source, so another source starts without them. */
const ANY_PLACE = { account: null, region: null } as const;

/**
 * The options of a filter whose values come from the list, each with its count over every source it is in. The value in
 * the address stays offered when no asset has it any more, so its filter can still be read and cleared.
 */
function facetOptions<T extends string>(
  items: readonly { value: T; count: number }[],
  chosen: T | null,
  label: (value: T) => string = (value) => value,
) {
  const counts = new Map<T, number>();
  for (const { value, count } of items) counts.set(value, (counts.get(value) ?? 0) + count);
  if (chosen && !counts.has(chosen)) counts.set(chosen, 0);
  return [...counts]
    .map(([value, count]) => ({ value, label: label(value), description: formatCount(count) }))
    .sort((left, right) => left.label.localeCompare(right.label));
}

/** Reassign owner for the selected assets: each keeps the change in its own history. */
const assetOwnerBatch: OwnerBatchRegister<OwnerBatchOutcome<"unchanged" | "retired">> = {
  noun: { get one() { return translate("assetNoun"); }, get many() { return translate("assetsNoun"); } },
  requestPrefix: "asset-owner",
  limit: ASSET_PAGE_SIZE,
  describe: (count) => translate("chooseTheirOwner", { count, number: formatCount(count) }),
  reassign: reassignAssetOwners,
};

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
  return source ? translate(`source_${asset.kind}`, { source }) : kindLabels[asset.kind];
}

export function AssetStateText({ state }: { state: AssetState }) {
  return <RegisterLifecycle kind="asset" state={state} />;
}

function RowDate({ asset, inColumn = false }: { asset: Asset; inColumn?: boolean }) {
  if (!asset.provider && asset.reviewDueOn) {
    const review = <Trans ns="incidents-actions-registers" i18nKey="review" components={{ date: <DateText value={asset.reviewDueOn} /> }} />;
    if (!asset.reviewOverdue) return review;
    // The column is named "Last seen", so a late review says that it is a review.
    if (inColumn) return <TightStack><StatusMark form="failure" label={translate("scheduleOverdue")} size="supporting" /><Text type="supporting" color="secondary">{review}</Text></TightStack>;
    return <DueText date={asset.reviewDueOn} state="overdue" size="supporting" />;
  }
  if (inColumn) return <DateText value={asset.lastSeenAt} />;
  return <><Trans ns="incidents-actions-registers" i18nKey="seen" components={{ date: <DateText value={asset.lastSeenAt} /> }} /></>;
}

/**
 * The asset inventory (`/connectors/assets`): DESIGN.md pattern 1, a register under the Connectors tabs. Source, owner
 * tag, owner, scope entry and last sighting stand under their column names; a narrower box shows two-line rows. The
 * search and the kind, source, state and decision filters, each option with its count, end the tabs row.
 */
export function AssetsPage({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const { t: inventory } = useTranslation();
  const narrow = useIsNarrow();
  const queryClient = useQueryClient();
  const [importOpen, setImportOpen] = useState(false);
  const route = parseAssetsRoute(search);
  const list = useAssetList(access, route, onAccessChange);
  const page = list.data;
  const assets = page?.assets ?? [];
  const filtered = hasAssetFilters(route);

  const toast = useActionToast();
  const isAutoHeight = useIsAutoHeightViewport();
  const [exporting, setExporting] = useState(false);
  const tableRef = useRef<HTMLTableElement>(null);
  const batch = useOwnerBatchSelection<Asset>({
    access,
    rows: assets,
    getLabel: (asset) => asset.name,
    canReassign: true,
    register: assetOwnerBatch,
    toolbarLabel: t("bulkAssetActions"),
    scopeKey: JSON.stringify([access.workspaceId, access.memberId, access.role]),
    tableRef,
    onAccessChange,
    onReassigned: () => void queryClient.invalidateQueries({ queryKey: assetKeys.lists(access) }),
    secondAction: {
      label: t("setScope"),
      change: SCOPE_CHANGE,
      doneMessage: (count) => t("scopeSetFor", { count, number: formatCount(count) }),
      renderDialog: (dialog) => (
        <AssetScopeDialog {...dialog} access={access} onAccessChange={onAccessChange} returnFocusFallbackRef={tableRef} />
      ),
    },
  });

  function downloadCsv() {
    if (exporting || !page) return;
    const count = page.matching;
    setExporting(true);
    void exportAssets(access, route, withRequestTimeout(new AbortController().signal, EXPORT_TIMEOUT_MS)).then(
      ({ blob, filename }) => {
        saveBlob(blob, filename);
        toast.done(t("assetsDownloaded", { count, number: formatCount(count) }));
      },
      (failure: unknown) => {
        if (isAuthError(failure)) onAccessChange(failure);
        else if (failure instanceof ControlScopeError) onAccessChange();
        else toast.failed(t(failure instanceof ApiRequestError && failure.code === "export_too_large" ? "tooManyAssetsToDownload" : "assetsNotDownloaded"));
      },
    ).finally(() => setExporting(false));
  }

  const navigate = (next: AssetsRoute, replace = true) =>
    onNavigateSearch(buildAssetsSearch(next), replace ? { replace: true, settled: true } : { settled: true });

  const searchBox = useDebouncedSearch(route.q, (q) => navigate({ ...route, q, ...FIRST_PAGE }), {
    discardOn: String(route.page),
  });

  const updateFilters = (patch: Partial<AssetsRoute>) => {
    const q = "q" in patch ? (patch.q ?? "") : searchBox.takeCommittedDraft();
    if ("q" in patch) searchBox.reset(q);
    navigate({ ...route, ...patch, q, ...FIRST_PAGE });
  };

  const counts = page?.counts;
  const countLabel = (count: number | undefined) => (count === undefined ? undefined : formatCount(count));
  const countText = page
    ? filtered
      ? t("ofAssets", { matching: formatCount(page.matching), total: formatCount(page.counts.total) })
      : t("assetCount", { count: page.matching, matching: formatCount(page.matching) })
    : undefined;

  const values = page?.facets;
  const ofSource = <T extends { source: string }>(items: readonly T[] | undefined) =>
    (items ?? []).filter((item) => !route.source || item.source === route.source);
  const sourceOptions = facetOptions(
    (values?.sources ?? []).map((item) => ({ value: item.source, count: item.count })),
    route.source,
    (source) => (source === MANUAL_SOURCE ? t("recordedByHand") : providerLabel(source)),
  );
  const accountNames = new Map(ofSource(values?.accounts).map((item) => [item.account, item.name]));
  const accountOptions = facetOptions(
    ofSource(values?.accounts).map((item) => ({ value: item.account, count: item.count })),
    route.account,
    (account) => accountNames.get(account) ?? account,
  );
  const regionOptions = facetOptions(
    ofSource(values?.regions).map((item) => ({ value: item.region, count: item.count })), route.region,
  );
  const typeOptions = facetOptions(
    ofSource(values?.types).map((item) => ({ value: item.type, count: item.count })),
    route.type,
    (type) => typeLabels[type],
  );

  const facets = (
    <>
      <FilterSelector
        label={t("source")}
        isLabelHidden
        defaultValue={ALL}
        value={route.source ?? ALL}
        options={[{ value: ALL, label: t("allAssetSources") }, ...sourceOptions]}
        onChange={(value) => updateFilters({ source: value === ALL ? null : value, ...ANY_PLACE })}
      />
      {accountOptions.length > 0 && (
        <FilterSelector
          label={t("cloudAccount")}
          isLabelHidden
          defaultValue={ALL}
          value={route.account ?? ALL}
          options={[{ value: ALL, label: t("allCloudAccounts") }, ...accountOptions]}
          onChange={(value) => updateFilters({ account: value === ALL ? null : value })}
        />
      )}
      {regionOptions.length > 0 && (
        <FilterSelector
          label={t("awsRegion")}
          isLabelHidden
          defaultValue={ALL}
          value={route.region ?? ALL}
          options={[{ value: ALL, label: t("allRegions") }, ...regionOptions]}
          onChange={(value) => updateFilters({ region: value === ALL ? null : value })}
        />
      )}
      <FilterSelector
        label={t("kind")}
        isLabelHidden
        defaultValue={ALL}
        value={route.kind ?? ALL}
        options={[
          { value: ALL, label: t("allKinds") },
          ...ASSET_KINDS.map((kind) => ({
            value: kind,
            label: kindPluralLabels[kind],
            description: countLabel(counts?.[kindCount[kind]]),
          })),
        ]}
        onChange={(value) => updateFilters({ kind: (ASSET_KINDS as readonly string[]).includes(value) ? value as AssetKind : null })}
      />
      {typeOptions.length > 0 && (
        <FilterSelector
          label={t("awsResourceType")}
          isLabelHidden
          defaultValue={ALL}
          value={route.type ?? ALL}
          options={[{ value: ALL, label: t("allResourceTypes") }, ...typeOptions]}
          onChange={(value) => updateFilters({ type: ASSET_TYPES.find((type) => type === value) ?? null })}
        />
      )}
      <FilterSelector
        label={t("state")}
        isLabelHidden
        defaultValue={ALL}
        value={route.state ?? ALL}
        options={[
          { value: ALL, label: t("allStates") },
          ...ASSET_STATES.map((state) => ({
            value: state,
            label: stateLabels[state],
            description: state === "not_seen" ? countLabel(counts?.notSeen) : undefined,
          })),
        ]}
        onChange={(value) => updateFilters({ state: (ASSET_STATES as readonly string[]).includes(value) ? value as AssetState : null })}
      />
      <FilterSelector
        label={t("needsADecision")}
        isLabelHidden
        showsRestingOption
        defaultValue={ALL}
        value={route.attention ?? ALL}
        options={[
          { value: ALL, label: t("anyDecision") },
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
    </>
  );
  const activeCount = assetFilterCount(route);

  const filterBar = (
    <FilterBar overflowLabels={overflowLabels}
      label={t("filterAssets")}
      count={narrow && countText ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : countText}
    >
      <TextInput
        label={t("searchAssets")}
        isLabelHidden
        placeholder={t("searchByName")}
        type="search"
        enterKeyHint="search"
        startIcon="search"
        value={searchBox.draft}
        onChange={searchBox.onChange}
        onKeyDown={searchBox.onKeyDown}
      />
      {narrow ? <NarrowFilters activeCount={activeCount}>{facets}</NarrowFilters> : facets}
    </FilterBar>
  );

  const showFilters = filtered || route.page > 1 || Boolean(page && page.counts.total + page.matching > 0);

  function sourceFacts(asset: Asset) {
    if (!isCloudSystem(asset)) return [asset.provider ? assetKindText(asset) : t("manualSystemSource")];
    const { service, region, ownerTag, ownerTagUnreadable }: Record<string, unknown> = asset.details;
    if (asset.provider !== "aws") {
      return [typeof service === "string" ? service : assetKindText(asset), typeof region === "string" && region];
    }
    const type = service === "RDS cluster" ? inventory("awsInventory.cluster") : service;
    return [
      typeof type === "string" ? inventory("awsInventory.service", { service: type }) : assetKindText(asset),
      typeof region === "string" && region,
      typeof ownerTag === "string" && ownerTag.trim()
        ? t("awsOwnerValue", { owner: ownerTag })
        : inventory(ownerTagUnreadable ? "awsInventory.unreadable" : "awsInventory.untagged"),
    ];
  }

  /** The AWS owner tag's value alone, for the column its header names. */
  function ownerTagText(asset: Asset) {
    if (asset.provider !== "aws") return undefined;
    const { ownerTag, ownerTagUnreadable }: Record<string, unknown> = asset.details;
    if (typeof ownerTag === "string" && ownerTag.trim()) return <bdi>{ownerTag}</bdi>;
    return inventory(ownerTagUnreadable ? "awsInventory.unreadable" : "awsInventory.untagged");
  }

  const hasAws = assets.some((item) => item.provider === "aws");
  const factHeaders = [
    { key: "source", label: t("source") },
    ...(hasAws ? [{ key: "tag", label: t("awsOwnerTag") }] : []),
    { key: "owner", label: t("owner") },
    { key: "scope", label: t("scope") },
    { key: "date", label: t("lastSeen") },
    ...(assets.some((item) => item.state !== "active") ? [{ key: "status", label: t("state") }] : []),
  ];
  const columns: TableColumn<Asset>[] = [{
    key: "asset",
    header: t("asset"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (asset) => {
      const [source, region, tag] = sourceFacts(asset);
      const owner = asset.owner
        ? personInSentence(asset.owner)
        : asset.provider === "aws"
          ? !narrow && <PersonFact key="owner" person={null} emptyLabel={t("noOwner")} open={asset.state === "active"} />
          : <PersonFact key="owner" person={null} emptyLabel={t("noOwner")} open={asset.state === "active"} />;
      const scope = scopeText(asset);
      const title = <Link href={assetHref(asset.id, route)}><BreakAtSeparators value={asset.name} /></Link>;
      return (
        <RowSummary
          columns={[
            { key: "source", size: "detail", content: <InlineFacts items={[source, region]} /> },
            ...(hasAws ? [{ key: "tag", size: "person" as const, content: ownerTagText(asset) }] : []),
            { key: "owner", size: "detail", content: asset.owner ? <PersonCell person={asset.owner} label={personInSentence(asset.owner)} /> : owner },
            { key: "scope", size: "detail", content: scope },
            { key: "date", size: "detail", content: <RowDate asset={asset} inColumn /> },
          ]}
          // Every row leads with its source's mark (a manual system with the neutral tile), so every name starts at one x.
          title={<Mark inline lazy kind="connector" id={asset.provider ?? "manual"}>{title}</Mark>}
          status={asset.state === "active" ? undefined : <AssetStateText state={asset.state} />}
          meta={(
            <InlineFacts
              items={[
                source, region, tag, owner,
                (asset.provider !== "aws" || !narrow) && scope,
              ]}
            />
          )}
          date={<RowDate asset={asset} />}
        />
      );
    },
  }];

  const hasMore = page?.nextOffset !== null && page?.nextOffset !== undefined;
  const pageCount = page ? Math.max(1, Math.ceil(page.matching / ASSET_PAGE_SIZE)) : route.page;

  // The connectors in view whose last run could not list every system they were asked for.
  const partial = route.kind && route.kind !== "system" ? [] : [...new Set(
    (page?.syncs ?? [])
      .filter((sync) => sync.kind === "system" && !sync.complete && (!route.source || route.source === sync.provider))
      .map((sync) => providerLabel(sync.provider)),
  )].sort((left, right) => left.localeCompare(right));

  const notice = list.isError ? (
    <PageFailure
      kind={page ? "refresh" : "load"}
      announcement="alert"
      title={page ? t("assetsCouldNotBeRefreshed") : t("assetsCouldNotBeLoaded")}
      description={page ? t("showingTheLastLoadedList") : undefined}
      onRetry={list.retry}
    />
  ) : partial.length > 0 ? (
    <Notice status="warning" title={inventory("awsInventory.partial", { sources: new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(partial) })} description={inventory("awsInventory.retry")} />
  ) : undefined;

  const closeDrawer = () => navigate({ ...route, openRecord: false });
  const tools = showFilters ? filterBar : list.isLoading ? <SearchFacetsSkeleton /> : undefined;
  // While assets are selected, their toolbar takes the place of the tabs row, as on the other registers.
  const tabs = connectorsViewTabs(access, "assets", tools);

  return (
    <PageHostProvider areaTabs={<SelectionToolbarSlot filterBar={tabs} selectionToolbar={isAutoHeight ? undefined : batch.selectionToolbar} />}>
      <Page
        type="register"
        primaryAction={(
          <Button data-create-action="true" label={t("addSystem")} icon={<Icon icon="oc:add" />} variant="primary" onClick={() => navigate({ ...route, openRecord: true }, false)} />
        )}
        secondaryActions={(
          <PageHeaderMenu label={t("register-import:more.assets")}
            items={[
              { label: t("register-import:open"), onClick: () => setImportOpen(true) },
              ...(page && page.matching > 0 ? [{ label: t("downloadCSV"), isDisabled: exporting, onClick: downloadCsv }] : []),
            ]} />
        )}
        notice={notice && batch.notice ? <ContentStack>{notice}{batch.notice}</ContentStack> : notice ?? batch.notice}
        overlays={(<>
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
          <RegisterImportDrawer access={access} register="assets" isOpen={importOpen} onClose={() => setImportOpen(false)}
            onChanged={() => void queryClient.invalidateQueries({ queryKey: assetKeys.lists(access) })}
            onAccessChange={onAccessChange} />
          {batch.dialog}
        </>)}
      >
        <ContentStack>
          {!page && list.isLoading ? (
            <RegionSkeleton label={t("loadingAssets")} rows={5} />
          ) : assets.length > 0 ? (
            <>
            <RegisterTable
              kind="records"
              tableRef={tableRef}
              plugins={batch.plugins}
              aria-label={t("assets")}
              aria-busy={list.isFetching}
              data={assets}
              idKey="id"
              columns={columns}
              factHeaders={factHeaders}
              isOneColumnList
              pagination={route.page > 1 || hasMore ? (
                <Pager
                  label={t("assetPages")}
                  page={route.page}
                  pageSize={ASSET_PAGE_SIZE}
                  itemCount={page?.assets.length ?? 0}
                  hasMore={hasMore}
                  getPageHref={(target) => assetsHref({ ...route, openRecord: false, page: Math.min(Math.max(target, 1), pageCount) })}
                />
              ) : undefined}
            />
            {isAutoHeight && batch.selectionToolbar}
            </>
          ) : page && route.page > 1 && page.matching > 0 ? (
            <EmptyState
              isCompact
              headingLevel={2}
              title={t("noAssetsOnThisPage")}
              description={t("theInventoryChangedSinceThisPageWas")}
              actions={<ActionLink href={assetsHref({ ...route, openRecord: false, ...FIRST_PAGE })} label={t("goToTheFirstPage")} />}
            />
          ) : page && filtered ? (
            <EmptyState
              headingLevel={2}
              title={t("noAssetsMatch")}
              description={t("changeOrClearTheSearchOrFilters")}
              actions={(
                <Button
                  label={t("clearFilters")}
                  variant="secondary"
                  onClick={() => updateFilters({ q: "", source: null, kind: null, type: null, ...ANY_PLACE, state: null, attention: null })}
                />
              )}
            />
          ) : page && (
            <OcEmptyState variant="first-use" headingLevel={2}
              hint={inventory("awsInventory.empty")}>
              {t("noAssetsYet")}
            </OcEmptyState>
          )}
        </ContentStack>
      </Page>
    </PageHostProvider>
  );
}

export default AssetsPage;
