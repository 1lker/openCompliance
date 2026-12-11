import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Pagination } from "@astryxdesign/core/Pagination";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { TITLE_MAX } from "../shared/limits";
import { useIsCompact } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, FilterBar, InlineFacts, ItemLines, MachineText, Page, PageFailure, RegisterTable } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person, personName } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { WorkspacePending } from "../WorkspaceFeedback";
import ApiTokenValueDialog from "./ApiTokenValueDialog";
import CreateApiTokenDrawer from "./CreateApiTokenDrawer";
import { apiTokenScopes, type ApiTokenRow, type NewApiToken } from "./transport";
import { isFailure, useApiTokens, type ApiTokenFailure } from "./useApiTokens";

export const CREATE_API_TOKEN_BUTTON_ID = "create-api-token";

type Task =
  | { kind: "revoke"; token: ApiTokenRow; error?: string }
  | { kind: "value"; token: ApiTokenRow; value: string };

/** Where keyboard focus goes once a dialog closes: a row's action menu, the create button or the page heading. */
type FocusTarget = { kind: "menu"; id: string } | { kind: "create" } | { kind: "heading" };

function focusElement(target: FocusTarget) {
  if (target.kind === "create") return document.getElementById(CREATE_API_TOKEN_BUTTON_ID);
  if (target.kind === "menu") {
    const menu = document.querySelector<HTMLElement>(`button[data-api-token-actions="${CSS.escape(target.id)}"]`);
    if (menu) return menu;
  }
  const heading = document.querySelector<HTMLElement>("main h1");
  if (heading && !heading.hasAttribute("tabindex")) heading.tabIndex = -1;
  return heading;
}

/** The controls an upload token is limited to by title, then its evidence requests by their control's title. */
function uploadTargetNames(token: ApiTokenRow) {
  const requests = new Map<string, number>();
  for (const request of token.evidenceRequests) requests.set(request.controlTitle, (requests.get(request.controlTitle) ?? 0) + 1);
  return [
    ...token.controls.map((control) => control.title),
    ...[...requests].map(([title, count]) => count === 1 ? `the evidence request for ${title}` : `${count} evidence requests for ${title}`),
  ];
}

function listed(names: string[]) {
  return names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}` : names.join("");
}

function scopeLabels(token: ApiTokenRow) {
  return token.scopes.map((scope) => {
    const label = apiTokenScopes[scope].label;
    if (scope === "push_results" && token.customRules.length > 0) {
      return `${label} for ${token.customRules.map((rule) => rule.title).join(", ")}`;
    }
    const targets = scope === "upload_evidence" ? uploadTargetNames(token) : [];
    return targets.length > 0 ? `${label} to ${listed(targets)}` : label;
  }).join(", ");
}

/** A token never used: an active one may still be, a revoked or expired one never will be. */
function neverUsed(token: ApiTokenRow) {
  return token.state === "active" ? "Not used yet" : "Never used";
}

/**
 * The state with the dates that go with it, on one line where the expiry and last use have no column of their own:
 * when an active token expires, or when it stopped, then its last use.
 */
function TokenState({ token }: { token: ApiTokenRow }) {
  const lastUse = token.lastUsedAt ? <>Last used <DateText value={token.lastUsedAt} withTime /></> : neverUsed(token);
  if (token.state === "active") {
    return <LifecycleText kind="api_token" state="active" detail={<>Expires <DateText value={token.expiresAt} /> · {lastUse}</>} />;
  }
  return <LifecycleText kind="api_token" state={token.state} date={token.revokedAt ?? token.expiresAt} detail={lastUse} />;
}

/** Matches a loaded token against a case-insensitive local search query. */
function tokenMatchesSearch(token: ApiTokenRow, rawQuery: string): boolean {
  const needle = rawQuery.replace(/\0/g, "").trim().toLowerCase();
  if (!needle) return true;
  return (
    token.name.toLowerCase().includes(needle)
    || token.hint.toLowerCase().includes(needle)
    || scopeLabels(token).toLowerCase().includes(needle)
    || personName(token.createdBy).toLowerCase().includes(needle)
    || token.state.toLowerCase().includes(needle)
  );
}

/**
 * The token's entry: its name, then one supporting line with the start of its value, its scopes and, stacked, who
 * created it; stacked, the state with its dates last.
 */
function TokenIdentity({ token, selfId, stacked }: { token: ApiTokenRow; selfId: string; stacked: boolean }) {
  const isSelf = token.createdBy.id === selfId;
  return (
    <ItemLines>
      <WrittenText weight="semibold"><bdi>{token.name}</bdi></WrittenText>
      <InlineFacts
        items={[
          <MachineText key="hint" type="supporting" color="secondary">{token.hint}…</MachineText>,
          scopeLabels(token),
          stacked && (
            <>
              Created by <bdi>{personName(token.createdBy)}</bdi>
              {isSelf && "\u00a0· You"}
            </>
          ),
        ]}
      />
      {stacked && <TokenState token={token} />}
    </ItemLines>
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

function TokenTable({ tokens, selfId, isWide, isFetching, pagination, onRevoke }: {
  tokens: ApiTokenRow[];
  selfId: string;
  isWide: boolean;
  isFetching: boolean;
  pagination?: ReactNode;
  onRevoke: (token: ApiTokenRow) => void;
}) {
  const shared = sharedNames(tokens);
  const wideIdentity: TableColumn<ApiTokenRow> = {
    key: "token",
    header: "API token",
    width: proportional(2),
    renderCell: (token) => <TokenIdentity token={token} selfId={selfId} stacked={false} />,
  };
  const stackedIdentity: TableColumn<ApiTokenRow> = {
    key: "token",
    header: "API token",
    width: proportional(2),
    renderCell: (token) => <TokenIdentity token={token} selfId={selfId} stacked />,
  };
  const createdBy: TableColumn<ApiTokenRow> = {
    key: "createdBy",
    header: "Created by",
    width: isWide ? proportional(1) : proportional(1.5),
    renderCell: (token) => {
      const markers = token.createdBy.id === selfId ? "You" : undefined;
      return isWide
        ? <Person person={token.createdBy} markers={markers} secondary={<DateText value={token.createdAt} />} inline />
        : <Person person={token.createdBy} markers={markers} inline />;
    },
  };
  const actions: TableColumn<ApiTokenRow> = {
    key: "actions",
    header: "Actions",
    width: pixel(96),
    renderCell: (token) => token.state !== "revoked" && (
      <MoreMenu
        data-api-token-actions={token.id}
        alignment="end"
        label={shared.has(token.name) ? `Actions for ${token.name} (${token.hint})` : `Actions for ${token.name}`}
        items={[{ label: "Revoke", variant: "destructive" as const, onClick: () => onRevoke(token) }]}
      />
    ),
  };
  const columns: TableColumn<ApiTokenRow>[] = isWide ? [
    wideIdentity,
    createdBy,
    {
      key: "state",
      header: "Status",
      width: pixel(120),
      renderCell: (token) => (
        <LifecycleText kind="api_token" state={token.state} date={token.revokedAt ?? undefined} />
      ),
    },
    {
      key: "expires",
      header: "Expires",
      width: pixel(120),
      renderCell: (token) => <Text><DateText value={token.expiresAt} /></Text>,
    },
    {
      key: "lastUsed",
      header: "Last used",
      width: pixel(140),
      renderCell: (token) => token.lastUsedAt
        ? <Text><DateText value={token.lastUsedAt} withTime /></Text>
        : <Text color="secondary">{neverUsed(token)}</Text>,
    },
    actions,
  ] : [
    wideIdentity,
    createdBy,
    { key: "state", header: "Status", width: proportional(1.5), renderCell: (token) => <TokenState token={token} /> },
    actions,
  ];
  const narrowColumns: TableColumn<ApiTokenRow>[] = [stackedIdentity, actions];
  return (
    <RegisterTable
      kind="records"
      aria-label="API tokens"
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
export default function ApiTokensView({ access, createRequest, onCreateReady, onAccessChange }: {
  access: WorkspaceAccess;
  createRequest: number;
  /** Whether the header's create action can open the drawer: only once the register, with its expiry dates, is loaded. */
  onCreateReady: (ready: boolean) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const vm = useApiTokens(access, onAccessChange);
  const toast = useActionToast();
  const isWide = !useIsCompact();
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<ApiTokenFailure>();
  const [task, setTask] = useState<Task>();
  const [focusTarget, setFocusTarget] = useState<FocusTarget>();
  const [search, setSearch] = useState("");
  const seenRequest = useRef(createRequest);
  const closeFocusCleanupRef = useRef<(() => void) | null>(null);
  const tokens = vm.register?.tokens;
  const searchInputRef = useCallback((input: HTMLInputElement | null) => {
    if (input) input.maxLength = TITLE_MAX;
  }, []);
  const trimmedSearch = search.trim();
  const visibleTokens = useMemo(
    () => (tokens ? (trimmedSearch ? tokens.filter((token) => tokenMatchesSearch(token, trimmedSearch)) : tokens) : []),
    [tokens, trimmedSearch],
  );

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
    setCreating(true);
  }, [createRequest]);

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
        setFocusTarget({ kind: "create" });
        toast.failed(result.message);
      } else if (result.message) {
        setCreateError(result);
      }
      return;
    }
    setCreating(false);
    if (trimmedSearch && !tokenMatchesSearch(result.token, trimmedSearch)) {
      setSearch("");
    }
    toast.done("API token created");
    if (result.value) setTask({ kind: "value", token: result.token, value: result.value });
    else setFocusTarget({ kind: "menu", id: result.token.id });
  }

  async function revoke(token: ApiTokenRow) {
    const result = await vm.revoke(token.id);
    if (isFailure(result)) {
      if (result.changed) {
        closeTask({ kind: "heading" });
        toast.failed(result.message);
      } else if (result.message) {
        setTask({ kind: "revoke", token, error: result.message });
      }
      return;
    }
    toast.done("API token revoked");
    closeTask({ kind: "heading" });
  }

  if (vm.status === "unavailable") {
    return (
      <Page type="register" actions={null}>
        <PageFailure
          kind="denied"
          headingLevel={2}
          title="API tokens unavailable"
          description="Could not confirm that you have workspace administration here. An administrator of this workspace can grant it."
          action={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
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
          title="Could not load API tokens"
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
    ? `${visibleCount} matching ${visibleCount === 1 ? "API token" : "API tokens"}${isPaged ? " on this page" : ""} · ${register.requestsPerMinute} requests a minute each`
    : `${vm.page > 1 || register.nextAfter
      ? `Showing ${count === 1 ? "1 API token" : `${count} API tokens`}`
      : count === 1 ? "1 API token" : `${count} API tokens`} · newest first · ${register.requestsPerMinute} requests a minute each`;
  const notice = vm.status === "error" ? (
    <PageFailure
      kind="refresh"
      headingLevel={2}
      announcement="alert"
      title={vm.current ? "Could not refresh API tokens" : "Could not load that page of API tokens"}
      description={vm.loadedAt ? undefined : "Showing the last loaded list."}
      loadedAt={vm.loadedAt || undefined}
      isRetrying={vm.isFetching}
      onRetry={vm.retry}
    />
  ) : undefined;
  const pagination = (vm.page > 1 || vm.hasMore) ? (
    <Pagination
      variant="none"
      page={vm.page}
      hasMore={vm.hasMore}
      onChange={vm.goTo}
      isDisabled={!vm.settled}
      label="API token pages"
    />
  ) : undefined;
  const revokeTask = task?.kind === "revoke" ? task : null;
  const valueTask = task?.kind === "value" ? task : null;
  const overlays = (
    <>
      <OverlayPresence value={creating}>
        <CreateApiTokenDrawer
          access={access}
          expiry={register.expiry}
          busy={vm.busy}
          error={createError}
          onClose={() => { setCreating(false); setCreateError(undefined); setFocusTarget({ kind: "create" }); }}
          onSubmit={(input) => void create(input)}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>
      <OverlayPresence value={revokeTask}>
        {(active) => (
          <ConfirmDialog
            onClose={() => closeTask({ kind: "menu", id: active.token.id })}
            title={`Revoke ${active.token.name}?`}
            description="Every request with it is refused from now on. What it did stays in Activity."
            error={active.error}
            actionLabel={active.error ? "Retry" : "Revoke API token"}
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
            onClose={() => closeTask({ kind: "create" })}
          />
        )}
      </OverlayPresence>
    </>
  );

  return (
    <Page type="register" notice={notice} overlays={overlays}>
      {count === 0 && vm.page === 1 ? (
        <EmptyState
          title="No API tokens yet"
          headingLevel={2}
          description="Use Create API token to let a script or internal tool read this workspace's status, push results for its custom rules or upload evidence to chosen evidence requests and controls."
        />
      ) : (
        <ContentStack as="section" aria-label="Workspace API tokens">
          {count > 0 ? (
            <>
              <FilterBar label="Filter API tokens" count={countText}>
                <TextInput
                  ref={searchInputRef}
                  label="Search API tokens"
                  isLabelHidden
                  placeholder="Search API tokens"
                  type="search"
                  enterKeyHint="search"
                  startIcon="search"
                  hasClear
                  value={search}
                  onChange={(value) => setSearch(value.replace(/\0/g, "").slice(0, TITLE_MAX))}
                />
              </FilterBar>
              {visibleCount > 0 ? (
                <TokenTable
                  tokens={visibleTokens}
                  selfId={access.memberId}
                  isWide={isWide}
                  isFetching={vm.isFetching}
                  pagination={pagination}
                  onRevoke={(token) => { toast.clearFailures(); setTask({ kind: "revoke", token }); }}
                />
              ) : (
                <>
                  <EmptyState
                    isCompact
                    title="No API tokens match"
                    headingLevel={2}
                    description={isPaged
                      ? "No API tokens on this page match. Clear the search or check another page."
                      : "Change or clear the search to see more API tokens."}
                    actions={<Button label="Clear search" variant="secondary" onClick={() => setSearch("")} />}
                  />
                  {pagination}
                </>
              )}
            </>
          ) : (
            <>
              <EmptyState
                isCompact
                title="No API tokens on this page"
                headingLevel={2}
                description="The list changed since this page was read. Return to the previous page to see the current API tokens."
              />
              {pagination}
            </>
          )}
        </ContentStack>
      )}
    </Page>
  );
}
