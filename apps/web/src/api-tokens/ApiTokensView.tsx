import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Pagination } from "@astryxdesign/core/Pagination";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { useActionToast } from "../ui/feedback";
import { Person, personName } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { WorkspacePending } from "../WorkspaceFeedback";
import ApiTokenValueDialog from "./ApiTokenValueDialog";
import CreateApiTokenDrawer from "./CreateApiTokenDrawer";
import { apiTokenScopes, type ApiTokenRow, type NewApiToken } from "./transport";
import { isFailure, useApiTokens, type ApiTokenFailure } from "./useApiTokens";

export const CREATE_API_TOKEN_BUTTON_ID = "create-api-token";
/** DESIGN.md 4.8: stacked rows below 640 px; every column from 1024 px; between them, the columns that fit. */
const STACKED_QUERY = "(width < 40rem)";
const WIDE_QUERY = "(width >= 64rem)";
type Layout = "stacked" | "medium" | "wide";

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

/**
 * The token's entry: its name, then one supporting line with the start of its value, its scopes and, stacked, who
 * created it; stacked, the state with its dates last.
 */
function TokenIdentity({ token, layout }: { token: ApiTokenRow; layout: Layout }) {
  return (
    <VStack gap={0.5}>
      <WrittenText weight="semibold"><bdi>{token.name}</bdi></WrittenText>
      <Text type="supporting" color="secondary" className="oc-facts-line">
        <Fact><span className="oc-machine-text">{token.hint}…</span></Fact>
        <Fact>{scopeLabels(token)}</Fact>
        {layout === "stacked" && <Fact>Created by <bdi>{personName(token.createdBy)}</bdi></Fact>}
      </Text>
      {layout === "stacked" && <TokenState token={token} />}
    </VStack>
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

function TokenTable({ tokens, layout, isFetching, onRevoke }: {
  tokens: ApiTokenRow[];
  layout: Layout;
  isFetching: boolean;
  onRevoke: (token: ApiTokenRow) => void;
}) {
  const shared = sharedNames(tokens);
  const identity: TableColumn<ApiTokenRow> = {
    key: "token",
    header: "API token",
    width: proportional(2),
    renderCell: (token) => <TokenIdentity token={token} layout={layout} />,
  };
  const createdBy: TableColumn<ApiTokenRow> = {
    key: "createdBy",
    header: "Created by",
    width: proportional(1),
    renderCell: (token) => layout === "wide"
      ? <Person person={token.createdBy} secondary={<DateText value={token.createdAt} />} inline />
      : <Person person={token.createdBy} inline />,
  };
  const actions: TableColumn<ApiTokenRow> = {
    key: "actions",
    header: "Actions",
    width: pixel(72),
    renderCell: (token) => token.state !== "revoked" && (
      <MoreMenu data-api-token-actions={token.id} size="lg" alignment="end"
        label={shared.has(token.name) ? `Actions for ${token.name} (${token.hint})` : `Actions for ${token.name}`}
        items={[{ label: "Revoke", variant: "destructive" as const, onClick: () => onRevoke(token) }]} />
    ),
  };
  const columns: TableColumn<ApiTokenRow>[] = layout === "stacked" ? [identity, actions]
    : layout === "medium" ? [
      identity,
      createdBy,
      { key: "state", header: "Status", width: proportional(2), renderCell: (token) => <TokenState token={token} /> },
      actions,
    ] : [
      identity,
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
    ];
  return (
    <VStack className="oc-whole-times">
      <Table aria-label="API tokens" aria-busy={isFetching} data={tokens} idKey="id" density="compact" dividers="rows" hasHover
        verticalAlign="middle" columns={columns} />
    </VStack>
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
  const isStacked = useMediaQuery(STACKED_QUERY);
  const isWide = useMediaQuery(WIDE_QUERY);
  const layout: Layout = isStacked ? "stacked" : isWide ? "wide" : "medium";
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<ApiTokenFailure>();
  const [task, setTask] = useState<Task>();
  const [focusTarget, setFocusTarget] = useState<FocusTarget>();
  const seenRequest = useRef(createRequest);
  const tokens = vm.register?.tokens;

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

  useEffect(() => {
    if (!focusTarget || task || creating) return;
    focusElement(focusTarget)?.focus();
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
      <Banner status="warning" role="alert" title={<Heading level={2}>API tokens unavailable</Heading>}
        description="Could not confirm that you have workspace administration here. An administrator of this workspace can grant it."
        endContent={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />
    );
  }
  if (!vm.register && vm.status === "loading") return <WorkspacePending view="api-tokens" />;
  if (!vm.register) {
    return (
      <Banner status="error" role="alert" title={<Heading level={2}>Could not load API tokens</Heading>}
        endContent={<Button label="Retry" variant="secondary" isLoading={vm.isFetching} onClick={vm.retry} />} />
    );
  }
  const { register } = vm;
  const count = register.tokens.length;

  return (
    <VStack gap={4}>
      {vm.status === "error" && (
        <Banner status="error" role="alert"
          title={<Heading level={2}>{vm.current ? "Could not refresh API tokens" : "Could not load that page of API tokens"}</Heading>}
          description={vm.loadedAt
            ? <>Showing the last loaded list from <DateText value={new Date(vm.loadedAt).toISOString()} withTime />.</>
            : "Showing the last loaded list."}
          endContent={<Button label="Retry" variant="secondary" isLoading={vm.isFetching} onClick={vm.retry} />} />
      )}
      {count === 0 && vm.page === 1 ? (
        <EmptyState title="No API tokens yet" headingLevel={2}
          description="Use Create API token to let a script or internal tool read this workspace's status, push results for its custom rules or upload evidence to chosen evidence requests and controls." />
      ) : (
        <VStack as="section" aria-label="Workspace API tokens" gap={3}>
          {count > 0 ? (
            <>
              <Text type="supporting" color="secondary" hasTabularNumbers>
                {vm.page > 1 || register.nextAfter
                  ? `Showing ${count === 1 ? "1 API token" : `${count} API tokens`}`
                  : count === 1 ? "1 API token" : `${count} API tokens`} · newest first
                · {register.requestsPerMinute} requests a minute each
              </Text>
              <TokenTable tokens={register.tokens} layout={layout} isFetching={vm.isFetching}
                onRevoke={(token) => { toast.clearFailures(); setTask({ kind: "revoke", token }); }} />
            </>
          ) : (
            <EmptyState isCompact title="No API tokens on this page" headingLevel={2}
              description="The list changed since this page was read. Return to the previous page to see the current API tokens." />
          )}
          {(vm.page > 1 || vm.hasMore) && (
            <Pagination variant="none" page={vm.page} hasMore={vm.hasMore} onChange={vm.goTo}
              isDisabled={!vm.settled} label="API token pages" />
          )}
        </VStack>
      )}

      {creating && (
        <CreateApiTokenDrawer access={access} expiry={register.expiry} busy={vm.busy} error={createError}
          onClose={() => { setCreating(false); setCreateError(undefined); setFocusTarget({ kind: "create" }); }}
          onSubmit={(input) => void create(input)} onAccessChange={onAccessChange} />
      )}
      {task?.kind === "revoke" && (
        <AlertDialog isOpen
          onOpenChange={(open) => { if (!open && !vm.busy) closeTask({ kind: "menu", id: task.token.id }); }}
          title={`Revoke ${task.token.name}?`}
          description={[
            task.error,
            "Every request with it is refused from now on. What it did stays in Activity.",
          ].filter(Boolean).join(" ")}
          actionLabel={task.error ? "Retry" : "Revoke API token"} isActionLoading={vm.busy}
          onAction={() => void revoke(task.token)} />
      )}
      {task?.kind === "value" && (
        <ApiTokenValueDialog token={task.token} value={task.value} onClose={() => closeTask({ kind: "create" })} />
      )}
    </VStack>
  );
}
