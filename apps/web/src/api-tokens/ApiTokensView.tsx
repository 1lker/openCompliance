import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Person } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { WorkspacePending } from "../WorkspaceFeedback";
import ApiTokenValueDialog from "./ApiTokenValueDialog";
import CreateApiTokenDrawer from "./CreateApiTokenDrawer";
import { apiTokenScopes, type ApiTokenRow, type NewApiToken } from "./transport";
import { isFailure, useApiTokens, type ApiTokenFailure } from "./useApiTokens";

export const CREATE_API_TOKEN_BUTTON_ID = "create-api-token";
const NARROW_QUERY = "(width < 48rem)";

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

/** One fact of a supporting line. Facts that share a line are joined by "·"; the mark never begins or ends a line. */
function Fact({ children }: { children: ReactNode }) {
  return (
    <span className="oc-fact">
      <span className="oc-fact-mark" aria-hidden="true">·</span>
      {children}
    </span>
  );
}

function scopeLabels(token: ApiTokenRow) {
  return token.scopes.map((scope) => apiTokenScopes[scope].label).join(", ");
}

function LastUsed({ token }: { token: ApiTokenRow }) {
  return token.lastUsedAt ? <DateText value={token.lastUsedAt} withTime /> : <>Not used yet</>;
}

/** The state, and on a narrow row the date that goes with it: the last use of an active token, else when it stopped. */
function TokenState({ token, isNarrow }: { token: ApiTokenRow; isNarrow: boolean }) {
  const detail = !isNarrow ? undefined
    : token.state === "active" ? (token.lastUsedAt ? <>Last used <LastUsed token={token} /></> : <LastUsed token={token} />)
      : token.state === "revoked" && token.revokedAt ? <DateText value={token.revokedAt} />
        : <DateText value={token.expiresAt} />;
  return <LifecycleText kind="api_token" state={token.state} detail={detail} />;
}

/** The token's entry: its name, then one supporting line with the start of its value, its scopes and, narrow, its expiry. */
function TokenIdentity({ token, isNarrow }: { token: ApiTokenRow; isNarrow: boolean }) {
  return (
    <VStack gap={0.5}>
      <WrittenText weight="semibold"><bdi>{token.name}</bdi></WrittenText>
      <Text type="supporting" className="oc-facts-line">
        <Fact><Code size="inherit">{token.hint}…</Code></Fact>
        <Fact>{scopeLabels(token)}</Fact>
        {isNarrow && token.state === "active" && <Fact>Expires <DateText value={token.expiresAt} /></Fact>}
      </Text>
      {isNarrow && <TokenState token={token} isNarrow />}
    </VStack>
  );
}

function TokenTable({ tokens, isNarrow, onRevoke }: {
  tokens: ApiTokenRow[];
  isNarrow: boolean;
  onRevoke: (token: ApiTokenRow) => void;
}) {
  const identity: TableColumn<ApiTokenRow> = {
    key: "token",
    header: "API token",
    width: proportional(2),
    renderCell: (token) => <TokenIdentity token={token} isNarrow={isNarrow} />,
  };
  const actions: TableColumn<ApiTokenRow> = {
    key: "actions",
    header: "Actions",
    width: pixel(72),
    renderCell: (token) => token.state !== "revoked" && (
      <MoreMenu data-api-token-actions={token.id} label={`Actions for ${token.name}`} size="lg" alignment="end"
        items={[{ label: "Revoke", variant: "destructive" as const, onClick: () => onRevoke(token) }]} />
    ),
  };
  const columns: TableColumn<ApiTokenRow>[] = isNarrow ? [identity, actions] : [
    identity,
    {
      key: "createdBy",
      header: "Created by",
      width: proportional(1),
      renderCell: (token) => <Person person={token.createdBy} secondary={<DateText value={token.createdAt} />} />,
    },
    {
      key: "state",
      header: "Status",
      width: pixel(120),
      renderCell: (token) => (
        <VStack gap={0.5}>
          <TokenState token={token} isNarrow={false} />
          {token.revokedAt && <Text type="supporting"><DateText value={token.revokedAt} /></Text>}
        </VStack>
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
        ? <Text><LastUsed token={token} /></Text>
        : <Text color="secondary">Not used yet</Text>,
    },
    actions,
  ];
  return (
    <VStack className="oc-whole-times">
      <Table aria-label="API tokens" data={tokens} idKey="id" density="compact" verticalAlign="top" columns={columns} />
    </VStack>
  );
}

/**
 * DESIGN.md pattern 1 (register list), with pattern 2 (create in a form drawer), pattern 11 (revoke from the row's
 * menu, confirmed) and pattern 12 (the new value, shown once).
 */
export default function ApiTokensView({ access, createRequest, onAccessChange }: {
  access: WorkspaceAccess;
  createRequest: number;
  onAccessChange: (error?: ApiError) => void;
}) {
  const vm = useApiTokens(access, onAccessChange);
  const toast = useActionToast();
  const isNarrow = useMediaQuery(NARROW_QUERY);
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<ApiTokenFailure>();
  const [task, setTask] = useState<Task>();
  const [focusTarget, setFocusTarget] = useState<FocusTarget>();
  const seenRequest = useRef(createRequest);
  const tokens = vm.register?.tokens;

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
    return <EmptyState title="API tokens unavailable" headingLevel={2}
      description="Could not confirm workspace administration access."
      actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />;
  }
  if (!vm.register && vm.status === "loading") return <WorkspacePending view="api-tokens" />;
  if (!vm.register) {
    return <Banner status="error" role="alert" title="Could not load API tokens" endContent={<Button label="Retry" onClick={vm.retry} />} />;
  }
  const { register } = vm;
  const count = register.tokens.length;

  return (
    <VStack gap={4}>
      {vm.status === "error" && (
        <Banner status="warning" role="status" title="Could not refresh API tokens. Showing the last loaded list."
          endContent={<Button label="Retry" onClick={vm.retry} />} />
      )}
      {count ? (
        <VStack as="section" aria-label="Workspace API tokens" gap={3}>
          <Text type="supporting" color="secondary" hasTabularNumbers>
            {count === 1 ? "1 API token" : `${count} API tokens`}{register.nextAfter ? " shown" : ""} · newest first
            · {register.requestsPerMinute} requests a minute each
          </Text>
          <TokenTable tokens={register.tokens} isNarrow={isNarrow}
            onRevoke={(token) => { toast.clearFailures(); setTask({ kind: "revoke", token }); }} />
          {vm.paging === "error" && <Banner status="error" role="alert" title="Could not load more API tokens." />}
          {register.nextAfter && (
            <VStack hAlign="start">
              <Button label={vm.paging === "error" ? "Retry loading more API tokens" : "Load more API tokens"} variant="secondary"
                isLoading={vm.paging === "loading"} onClick={vm.loadMore} />
            </VStack>
          )}
        </VStack>
      ) : (
        <EmptyState title="No API tokens yet" headingLevel={2}
          description="Use Create API token to let a script or internal tool read this workspace's status." />
      )}

      {creating && (
        <CreateApiTokenDrawer expiry={register.expiry} busy={vm.busy} error={createError}
          onClose={() => { setCreating(false); setCreateError(undefined); setFocusTarget({ kind: "create" }); }}
          onSubmit={(input) => void create(input)} />
      )}
      {task?.kind === "revoke" && (
        <AlertDialog isOpen
          onOpenChange={(open) => { if (!open && !vm.busy) closeTask({ kind: "menu", id: task.token.id }); }}
          title={`Revoke API token ${task.token.name}?`}
          description={[
            task.error,
            "Every request with it is refused from now on. What it did stays in Activity.",
          ].filter(Boolean).join(" ")}
          actionLabel={task.error ? "Retry revoking" : "Revoke API token"} isActionLoading={vm.busy}
          onAction={() => void revoke(task.token)} />
      )}
      {task?.kind === "value" && (
        <ApiTokenValueDialog token={task.token} value={task.value} onClose={() => closeTask({ kind: "create" })} />
      )}
    </VStack>
  );
}
