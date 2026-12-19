import { useListSearch } from "../routes/useListSearch";
import { i18n } from "../i18n";
import { formatCount } from "../ui/format";
import { translate } from "../i18n/activity-tokens";
import { Trans, useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { Fragment, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { personFact } from "../ui/Person";
import {
  ActionLink,
  ContentStack,
  FilterBar,
  FilterFooter,
  InlineFacts,
  InlineRow,
  ItemLines,
  MachineText,
  Page,
  PageFailure,
  RegisterTable,
  RowHoverActions,
  SettingRow,
  SettingRows,
  TextLink,
} from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Pager, EmptyState as OcEmptyState } from "../ui/states";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { WorkspacePending } from "../WorkspaceFeedback";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import ServiceAccess from "./ServiceAccess";
import ApiTokenValueDialog from "./ApiTokenValueDialog";
import CreateApiTokenDrawer, { type CreateApiTokenPreset } from "./CreateApiTokenDrawer";
import { apiTokenScopes, type ApiTokenRow, type NewApiToken } from "./transport";
import { isFailure, useApiTokens, type ApiTokenFailure } from "./useApiTokens";
import { PageUnavailable } from "../routes/ViewUnavailable";

export const CREATE_API_TOKEN_BUTTON_ID = "create-api-token";

type Task =
  | { kind: "revoke"; token: ApiTokenRow; error?: string }
  | { kind: "value"; token: ApiTokenRow; value: string };

/** Where keyboard focus goes once a dialog closes: a row's action menu, the create button or the page heading. */
type FocusTarget = { kind: "menu"; id: string } | { kind: "create" | "service" } | { kind: "heading" };

function focusElement(target: FocusTarget) {
  if (target.kind === "service") return document.getElementById("create-service-account");
  if (target.kind === "create") return document.getElementById(CREATE_API_TOKEN_BUTTON_ID);
  if (target.kind === "menu") {
    const menu = document.querySelector<HTMLElement>(`button[data-api-token-actions="${CSS.escape(target.id)}"]`);
    if (menu) return menu;
  }
  const heading = document.querySelector<HTMLElement>("main h1");
  if (heading && !heading.hasAttribute("tabindex")) heading.tabIndex = -1;
  return heading;
}

/** The most controls, requests or rules a row names one by one; past it the row counts them and the panel lists them. */
const LISTED_TARGETS_MAX = 2;

/** The controls an upload token is limited to by title, then its evidence requests by their control's title. */
function uploadTargetNames(token: ApiTokenRow) {
  const requests = new Map<string, number>();
  for (const request of token.evidenceRequests) requests.set(request.controlTitle, (requests.get(request.controlTitle) ?? 0) + 1);
  return [
    ...token.controls.map((control) => control.title),
    ...[...requests].map(([title, count]) => translate("requestFor", { title, count, total: formatCount(count) })),
  ];
}

/** Whether the row counts the token's targets instead of naming them, so the panel holds the full list. */
function hasLongTargets(token: ApiTokenRow) {
  return token.controls.length + token.evidenceRequests.length > LISTED_TARGETS_MAX
    || token.customRules.length > LISTED_TARGETS_MAX;
}

/** The upload targets as counts: "95 controls", "3 evidence requests". */
function uploadTargetCounts(token: ApiTokenRow) {
  return [
    token.controls.length > 0
      && translate("targetControls", { count: token.controls.length, total: formatCount(token.controls.length) }),
    token.evidenceRequests.length > 0
      && translate("targetRequests", { count: token.evidenceRequests.length, total: formatCount(token.evidenceRequests.length) }),
  ].filter((part): part is string => Boolean(part));
}

function listed(names: string[]) {
  return names.length > 1 ? translate("listEnd", { first: names.slice(0, -1).join(", "), last: names[names.length - 1] }) : names.join("");
}

/**
 * The scopes with what each reaches. A revoked or expired token names its scopes only; a long list of controls,
 * requests or rules is counted, and the full list opens in the token's panel. `full` names every target, for search.
 */
function scopeLabels(token: ApiTokenRow, full = false) {
  const quiet = !full && token.state !== "active";
  const counted = !full && hasLongTargets(token);
  return token.scopes.map((scope) => {
    const label = apiTokenScopes[scope].label;
    if (quiet) return label;
    if (scope === "push_results" && token.customRules.length > 0) {
      const rules = counted && token.customRules.length > LISTED_TARGETS_MAX
        ? translate("targetRules", { count: token.customRules.length, total: formatCount(token.customRules.length) })
        : token.customRules.map((rule) => rule.title).join(", ");
      return translate("scopeRules", { label, rules });
    }
    if (scope !== "upload_evidence") return label;
    const targets = counted ? uploadTargetCounts(token) : uploadTargetNames(token);
    return targets.length > 0 ? translate("scopeTargets", { label, targets: listed(targets) }) : label;
  }).join(", ");
}

/** The counted targets as a link in the facts text's size: Trans passes the count in as its children. */
function CountLink({ onOpen, children }: { onOpen: () => void; children?: ReactNode }) {
  return <TextLink onClick={onOpen} type="inherit">{children}</TextLink>;
}

/**
 * The scopes fact of a row. Where the row counts a long list ("Upload evidence to 93 controls"), the count is a link
 * in the same text that opens the token's panel with the full list, so the row grows no line for it.
 */
function ScopeFact({ token, onInspect }: { token: ApiTokenRow; onInspect: (token: ApiTokenRow) => void }) {
  if (token.serviceAccountId || token.state !== "active" || !hasLongTargets(token)) return <>{scopeLabels(token)}</>;
  const link = <CountLink onOpen={() => onInspect(token)} />;
  const parts = token.scopes.map((scope) => {
    const label = apiTokenScopes[scope].label;
    if (scope === "push_results" && token.customRules.length > LISTED_TARGETS_MAX) {
      const rules = translate("targetRules", { count: token.customRules.length, total: formatCount(token.customRules.length) });
      return <Trans key={scope} ns="activity-tokens" i18nKey="scopeRulesLink" values={{ label, rules }} components={{ count: link }} />;
    }
    if (scope === "upload_evidence" && token.controls.length + token.evidenceRequests.length > LISTED_TARGETS_MAX) {
      const targets = listed(uploadTargetCounts(token));
      return <Trans key={scope} ns="activity-tokens" i18nKey="scopeTargetsLink" values={{ label, targets }} components={{ count: link }} />;
    }
    return <Fragment key={scope}>{scopeLabels({ ...token, scopes: [scope] })}</Fragment>;
  });
  return <>{parts.map((part, index) => <Fragment key={index}>{index > 0 && ", "}{part}</Fragment>)}</>;
}

/** A token never used: an active one may still be, a revoked or expired one never will be. */
function neverUsed(token: ApiTokenRow) {
  return token.state === "active" ? translate("notUsedYet") : translate("neverUsed");
}

/**
 * The state with the dates that go with it, on one line where the expiry and last use have no column of their own:
 * when an active token expires, or when it stopped, then its last use.
 */
function TokenState({ token }: { token: ApiTokenRow }) {
  const lastUse = token.lastUsedAt ? <>{translate("lastUsed")} <DateText value={token.lastUsedAt} withTime /></> : neverUsed(token);
  if (token.state === "active") {
    return <LifecycleText kind="api_token" state="active" detail={<>{translate("expires")} <DateText value={token.expiresAt} /> · {lastUse}</>} />;
  }
  return <LifecycleText kind="api_token" state={token.state} date={token.revokedAt ?? token.expiresAt} detail={lastUse} />;
}

/** Matches a loaded token against a case-insensitive local search query. */
function tokenMatchesSearch(token: ApiTokenRow, rawQuery: string): boolean {
  const needle = rawQuery.replace(/\0/g, "").trim().toLowerCase();
  if (!needle) return true;
  return (
    token.name.toLowerCase().includes(needle)
    || (Boolean(token.serviceAccountId) && translate("serviceAccount").toLowerCase().includes(needle))
    || token.hint.toLowerCase().includes(needle)
    || scopeLabels(token, true).toLowerCase().includes(needle)
    || (token.createdBy.displayName.trim() || translate("unnamed")).toLowerCase().includes(needle)
    || Boolean(token.responsible?.displayName.trim().toLowerCase().includes(needle))
    || token.state.toLowerCase().includes(needle)
    || i18n.t(`workspace-admin:lifecycle.api_token.${token.state}`).toLowerCase().includes(needle)
  );
}

/**
 * The token's entry: its name, then one supporting line with the start of its value, its scopes and who created it
 * and when; stacked, the state with its dates last, and the row's menu at the end of the first line.
 */
function TokenIdentity({ token, selfId, stacked, menu, onInspect }: {
  onInspect: (token: ApiTokenRow) => void;
  token: ApiTokenRow;
  selfId: string;
  stacked: boolean;
  menu?: ReactNode;
}) {
  const isSelf = token.createdBy.id === selfId;
  const lines = (
    <ItemLines>
      <WrittenText><bdi>{token.name}</bdi></WrittenText>
      <InlineFacts
        items={[
          token.serviceAccountId && translate("serviceAccount"),
          <MachineText key="hint" type="supporting" color="secondary">{token.hint}…</MachineText>,
          <ScopeFact key="scopes" token={token} onInspect={onInspect} />,
          <>
            <Trans ns="activity-tokens" i18nKey={token.serviceAccountId ? "firstCreated" : "createdBy"} components={{
              date: <DateText value={token.createdAt} withTime={Boolean(token.serviceAccountId)} />,
              person: <bdi>{token.createdBy.displayName.trim() || translate("unnamed")}</bdi>,
            }} />
            {isSelf && translate("self")}
          </>,
          token.serviceAccountId && (token.lastRotatedAt
            ? <Trans ns="activity-tokens" i18nKey="lastRotated" components={{
              date: <DateText value={token.lastRotatedAt} withTime />,
            }} />
            : translate("neverRotated")),
          // Who answers for the account, once it is not its creator or that member left the workspace.
          token.responsible && (token.responsible.id !== token.createdBy.id || token.responsible.active === false)
            && translate("responsibleFact", { person: personFact(token.responsible) }),
        ]}
      />
      {stacked && <TokenState token={token} />}
      {token.serviceAccountId && token.state !== "revoked" && (
        <ActionLink isFlush label={translate("manageAccess")} onClick={() => onInspect(token)} />
      )}
    </ItemLines>
  );
  if (!menu) return lines;
  return (
    <InlineRow vAlign="start" wrap="nowrap" fill="start" justify="between">
      {lines}
      {menu}
    </InlineRow>
  );
}

/** The names two or more tokens share: their menus add the start of the value, so each menu has its own name. */
function sharedNames(tokens: readonly ApiTokenRow[]) {
  const seen = new Set<string>();
  const shared = new Set<string>();
  for (const token of tokens) {
    if (seen.has(token.name)) shared.add(token.name);
    seen.add(token.name);
  }
  return shared;
}

function TokenTable({ tokens, selfId, isFetching, pagination, onRevoke, onInspect }: {
  tokens: ApiTokenRow[];
  selfId: string;
  isFetching: boolean;
  pagination?: ReactNode;
  onInspect: (token: ApiTokenRow) => void;
  onRevoke: (token: ApiTokenRow) => void;
}) {
  const shared = sharedNames(tokens);
  const rowMenu = (token: ApiTokenRow) => token.state !== "revoked" && (
    <RowHoverActions>
      <MoreMenu
        data-api-token-actions={token.id}
        alignment="end"
        label={translate(shared.has(token.name) ? "tokenActionsHint" : "tokenActions", { name: token.name, hint: token.hint })}
        items={[{ label: translate(token.serviceAccountId ? "revokeService" : "revoke"),
          variant: "destructive" as const, onClick: () => onRevoke(token) }]}
      />
    </RowHoverActions>
  );
  // Who made it, when, and the start of its value sit under the name; the state carries its expiry and last use.
  const columns: TableColumn<ApiTokenRow>[] = [
    {
      key: "token",
      header: translate("apiToken"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: (token) => <TokenIdentity onInspect={onInspect} token={token} selfId={selfId} stacked={false} />,
    },
    {
      key: "state",
      header: translate("status"),
      width: proportional(1.5, { minWidth: 0 }),
      renderCell: (token) => <TokenState token={token} />,
    },
    {
      key: "actions",
      header: <VisuallyHidden>{translate("actions")}</VisuallyHidden>,
      width: pixel(56),
      align: "end",
      renderCell: rowMenu,
    },
  ];
  // Stacked, one column holds the whole entry and its menu, so no header row or side column is left over it.
  const narrowColumns: TableColumn<ApiTokenRow>[] = [
    {
      key: "token",
      header: translate("apiToken"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (token) => (
        <TokenIdentity onInspect={onInspect} token={token} selfId={selfId} stacked menu={rowMenu(token) || undefined} />
      ),
    },
  ];
  return (
    <RegisterTable
      kind="records"
      aria-label={translate("apiTokens")}
      aria-busy={isFetching}
      data={tokens}
      idKey="id"
      verticalAlign="middle"
      columns={columns}
      narrowColumns={narrowColumns}
      pagination={pagination}
    />
  );
}

/**
 * DESIGN.md pattern 1 (register list), with pattern 2 (create in a form drawer), pattern 11 (revoke from the row's
 * menu, confirmed) and pattern 12 (the new value, shown once).
 */
export default function ApiTokensView({ access, createRequest, search: routeSearch = "", onCreateReady, onNavigateSearch,
  onAccessChange }: {
  access: WorkspaceAccess;
  createRequest: number;
  /** The route's search: `create=push_results` (with `rule`) opens the create form for that custom rule. */
  search?: string;
  /** Whether the header's create action can open the drawer: only once the register, with its expiry dates, is loaded. */
  onCreateReady: (ready: boolean) => void;
  onNavigateSearch?: (search: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("activity-tokens");
  const vm = useApiTokens(access, onAccessChange);
  const toast = useActionToast();
  const [service, setService] = useState(false);
  const createFocus: FocusTarget = { kind: service ? "service" : "create" };
  const [inspected, setInspected] = useState<string>();
  const [creating, setCreating] = useState(false);
  const [preset, setPreset] = useState<CreateApiTokenPreset>();
  const [createError, setCreateError] = useState<ApiTokenFailure>();
  const [task, setTask] = useState<Task>();
  const [focusTarget, setFocusTarget] = useState<FocusTarget>();
  const search = useListSearch(t("searchAPITokens"));
  const seenRequest = useRef(createRequest);
  const closeFocusCleanupRef = useRef<(() => void) | null>(null);
  const tokens = vm.register?.tokens;
  const trimmedSearch = search.q;
  const visibleTokens = trimmedSearch ? tokens?.filter((token) => tokenMatchesSearch(token, trimmedSearch)) ?? [] : tokens ?? [];

  const canCreate = Boolean(vm.register) && vm.status !== "unavailable";
  useEffect(() => {
    onCreateReady(canCreate);
  }, [canCreate, onCreateReady]);
  useEffect(() => () => onCreateReady(false), [onCreateReady]);

  useEffect(() => {
    if (createRequest === seenRequest.current) return;
    seenRequest.current = createRequest;
    toast.clearFailures();
    setCreateError(undefined);
    setPreset(undefined);
    setService(false);
    setCreating(true);
  }, [createRequest]);

  // A custom rule's "Create API token" link: once the form can open, it opens for that rule, and the link's
  // parameters leave the address so a reload or Back does not open it again.
  const linked = useMemo<{ preset: CreateApiTokenPreset; rest: string } | undefined>(() => {
    const params = new URLSearchParams(routeSearch);
    if (params.get("create") !== "push_results") return undefined;
    const rule = params.get("rule");
    params.delete("create");
    params.delete("rule");
    params.set("view", "api-tokens");
    return { preset: { scope: "push_results", ...(rule ? { rule } : {}) }, rest: `?${params}` };
  }, [routeSearch]);
  const onNavigateSearchRef = useRef(onNavigateSearch);
  onNavigateSearchRef.current = onNavigateSearch;
  useEffect(() => {
    if (!linked || !canCreate) return;
    toast.clearFailures();
    setCreateError(undefined);
    setPreset(linked.preset);
    setService(false);
    setCreating(true);
    onNavigateSearchRef.current?.(linked.rest, { replace: true, settled: true });
  }, [linked, canCreate]);

  useEffect(() => () => {
    closeFocusCleanupRef.current?.();
    closeFocusCleanupRef.current = null;
  }, []);

  useEffect(() => {
    if (task || creating) {
      closeFocusCleanupRef.current?.();
      closeFocusCleanupRef.current = null;
      return;
    }
    if (!focusTarget) return;
    const target = focusTarget;
    closeFocusCleanupRef.current?.();
    closeFocusCleanupRef.current = focusAfterClosingModals(() => focusElement(target));
    setFocusTarget(undefined);
  }, [focusTarget, task, creating, tokens]);

  function closeTask(target: FocusTarget) {
    setTask(undefined);
    setFocusTarget(target);
  }

  async function create(input: NewApiToken) {
    const result = await vm.create(input);
    if (isFailure(result)) {
      if (result.changed) {
        setCreating(false);
        setFocusTarget(createFocus);
        toast.failed(result.message);
      } else if (result.message) {
        setCreateError(result);
      }
      return;
    }
    setCreating(false);
    if (trimmedSearch && !tokenMatchesSearch(result.token, trimmedSearch)) {
      search.clear();
    }
    toast.done(t(service ? "serviceCreated" : "apiTokenCreated"));
    if (result.value) setTask({ kind: "value", token: result.token, value: result.value });
    else setFocusTarget({ kind: "menu", id: result.token.id });
  }

  async function revoke(token: ApiTokenRow) {
    const result = token.serviceAccountId ? await vm.revokeService(token.serviceAccountId) : await vm.revoke(token.id);
    if (isFailure(result)) {
      if (result.changed) {
        closeTask({ kind: "heading" });
        toast.failed(result.message);
      } else if (result.message) {
        setTask({ kind: "revoke", token, error: result.message });
      }
      return;
    }
    toast.done(t(token.serviceAccountId ? "serviceRevoked" : "apiTokenRevoked"));
    closeTask({ kind: "heading" });
  }

  if (vm.status === "unavailable") {
    return (
      <Page type="register" actions={null}>
        <PageUnavailable />
      </Page>
    );
  }
  if (!vm.register && vm.status === "loading") return <WorkspacePending view="api-tokens" />;
  if (!vm.register) {
    return (
      <Page type="register">
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("couldNotLoadAPITokens")}
          isRetrying={vm.isFetching}
          onRetry={vm.retry}
        />
      </Page>
    );
  }
  const { register } = vm;
  const count = register.tokens.length;
  const isPaged = vm.page > 1 || vm.hasMore;
  const hasSearch = trimmedSearch.length > 0;
  const visibleCount = visibleTokens.length;
  const countText = hasSearch
    ? visibleCount > 0
      ? t(isPaged ? "matchingPage" : "matching", { count: visibleCount, total: formatCount(visibleCount) })
      : undefined
    : t("newest", { count, total: formatCount(count) });
  const notice = vm.status === "error" ? (
    <PageFailure
      kind="refresh"
      headingLevel={2}
      announcement="alert"
      title={vm.current ? t("tokenRefreshError") : t("tokenPageError")}
      description={vm.loadedAt ? undefined : t("staleList")}
      loadedAt={vm.loadedAt || undefined}
      isRetrying={vm.isFetching}
      onRetry={vm.retry}
    />
  ) : undefined;
  const pagination = (vm.page > 1 || vm.hasMore) ? (
    <Pager
      page={vm.page}
      pageSize={REGISTER_PAGE_SIZE}
      itemCount={count}
      hasMore={vm.hasMore}
      onChange={vm.goTo}
      isDisabled={!vm.settled}
      label={t("apiTokenPages")}
    />
  ) : undefined;
  const revokeTask = task?.kind === "revoke" ? task : null;
  const valueTask = task?.kind === "value" ? task : null;
  const overlays = (
    <>
      <OverlayPresence value={tokens?.find((token) => token.id === inspected) ?? null}>
        {(token) => <ServiceAccess access={access} token={token} busy={vm.busy} onClose={() => {
          setInspected(undefined);
        }} onRevoke={vm.revokeService} onReassign={vm.reassign} onReload={vm.retry} onAccessChange={onAccessChange} />}
      </OverlayPresence>
      <OverlayPresence value={creating}>
        <CreateApiTokenDrawer
          service={service}
          access={access}
          expiry={register.expiry}
          requestsPerMinute={register.requestsPerMinute}
          busy={vm.busy}
          error={createError}
          preset={preset}
          onClose={() => { setCreating(false); setCreateError(undefined); setFocusTarget(createFocus); }}
          onSubmit={(input) => void create(input)}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>
      <OverlayPresence value={revokeTask}>
        {(active) => (
          <ConfirmDialog
            cancelLabel={t("cancel")}
            onClose={() => closeTask({ kind: "menu", id: active.token.id })}
            title={t("revokeTitle", { name: active.token.name })}
            description={t(active.token.serviceAccountId ? "revokeServiceHint" : "revokeHint")}
            error={active.error}
            actionLabel={active.error ? t("retry") : t(active.token.serviceAccountId ? "revokeService" : "revokeAPIToken")}
            isBusy={vm.busy}
            onConfirm={() => void revoke(active.token)}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={valueTask}>
        {(active) => (
          <ApiTokenValueDialog
            token={active.token}
            value={active.value}
            onClose={() => closeTask(createFocus)}
          />
        )}
      </OverlayPresence>
    </>
  );

  return (
    <Page type="register" notice={notice} overlays={overlays}>
      <SettingRows aria-label={t("services")}>
        <SettingRow label={t("services")} labelTooltip={t("servicesHint")}
          value={<Button id="create-service-account" label={t("createService")} variant="secondary" isDisabled={!canCreate} onClick={() => {
            toast.clearFailures();
            setPreset(undefined);
            setCreateError(undefined);
            setService(true);
            setCreating(true);
          }} />} />
      </SettingRows>
      <FilterBar committedSearch={search.q} label={t("filterAPITokens")} count={count ? countText : undefined}>{search.input}</FilterBar>
      {count === 0 && vm.page === 1 ? (
        <OcEmptyState variant="first-use" headingLevel={2}
          hint={t("emptyTokensHint")}>
          {t("noAPITokensYet")}
        </OcEmptyState>
      ) : (
        <ContentStack as="section" aria-label={t("workspaceAPITokens")}>
          {count > 0 ? (
            <>
              {visibleCount > 0 ? (
                <TokenTable
                  tokens={visibleTokens}
                  selfId={access.memberId}
                  isFetching={vm.isFetching}
                  pagination={pagination}
                  onInspect={(token) => setInspected(token.id)}
                  onRevoke={(token) => { toast.clearFailures(); setTask({ kind: "revoke", token }); }}
                />
              ) : (
                <>
                  <EmptyState
                    isCompact
                    title={isPaged ? t("noPageMatches") : t("noAPITokensMatch")}
                    description={t("searchHint")}
                    headingLevel={2}
                    actions={<Button label={t("clearSearch")} variant="secondary" onClick={search.clear} />}
                  />
                  {pagination}
                </>
              )}
              {!isPaged && <FilterFooter total={count} matching={visibleCount}
                onClear={visibleCount ? search.clear : undefined} />}
            </>
          ) : (
            <>
              <EmptyState
                isCompact
                title={t("noAPITokensOnThisPage")}
                headingLevel={2}
                description={t("listChanged")}
              />
              {pagination}
            </>
          )}
        </ContentStack>
      )}
    </Page>
  );
}
