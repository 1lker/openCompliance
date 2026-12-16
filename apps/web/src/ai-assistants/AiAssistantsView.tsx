import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { AssistantPermissions, grants, type Permission } from "./AssistantPermissions";
import type { WorkspaceAccess } from "../api";
import { apiErrorCode } from "../shared/apiError";
import { TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useIsNarrow } from "../ui/breakpoints";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import { CopyInline } from "../ui/Identifier";
import {
  ContentStack,
  EmptyState,
  InlineFacts,
  InlineRow,
  ItemLines,
  MachineText,
  Page,
  PageFailure,
  Region,
  RegisterTable,
  RowHoverActions,
  SecretCard,
  SettingRow,
  SettingRows,
} from "../ui/layout";
import { OneTimeValueField } from "../ui/OneTimeValueField";
import { ConfirmDialog, InfoDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { personName } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { AuthorizeDialog } from "./AuthorizeDialog";
import {
  aiAssistantKeys,
  authorizationRequest,
  createAiAssistantToken,
  readAiAssistantAccess,
  revokeAiAssistantToken,
  setAiAssistantAccess,
  type AiAssistantAccess,
  type AiAssistantTokenRow,
  type NewAiAssistantToken,
} from "./transport";

/** The assistants the setup steps cover, in the order the picker lists them. */
type Client = "claude-code" | "claude-desktop" | "cursor" | "chatgpt";
const TOKEN_PLACEHOLDER = "YOUR_TOKEN";

/** The server's full address: the path the server reports, on the address this browser reached the app at. */
function serverAddress(path: string) {
  return new URL(path, window.location.origin).toString();
}

function setupCode(client: Client, url: string, token: string): { language: string; title: string; code: string } {
  switch (client) {
    case "claude-code":
      return {
        language: "bash",
        title: "Terminal",
        code: `claude mcp add --transport http open-compliance ${url} \\\n  --header "Authorization: Bearer ${token}"`,
      };
    case "claude-desktop":
      return {
        language: "json",
        title: "claude_desktop_config.json",
        code: JSON.stringify({
          mcpServers: {
            "open-compliance": {
              command: "npx",
              args: ["-y", "mcp-remote", url, "--header", "Authorization:${AUTH_HEADER}"],
              env: { AUTH_HEADER: `Bearer ${token}` },
            },
          },
        }, null, 2),
      };
    case "cursor":
      return {
        language: "json",
        title: "~/.cursor/mcp.json",
        code: JSON.stringify({
          mcpServers: { "open-compliance": { url, headers: { Authorization: `Bearer ${token}` } } },
        }, null, 2),
      };
    case "chatgpt":
      return { language: "text", title: "Server URL", code: url };
  }
}

const clientSteps: Record<Client, string> = {
  "claude-code": "Run this once in a terminal. Claude Code then lists the workspace's tools under open-compliance.",
  "claude-desktop":
    "In Claude Desktop, open Settings, Developer, Edit Config, add this server to the file, and restart Claude Desktop. It needs Node.js.",
  cursor: "Add this server to the file, or to .cursor/mcp.json in a project, then turn it on in Cursor's MCP settings.",
  chatgpt:
    "In ChatGPT, open Plugins, choose + and Add custom MCP server, paste the server address and set authentication to OAuth. ChatGPT then sends you here to allow it, so it needs no token. ChatGPT has to reach the address from the internet.",
};

const clientOptions: Array<{ value: Client; label: string }> = [
  { value: "claude-code", label: "Claude Code" },
  { value: "claude-desktop", label: "Claude Desktop" },
  { value: "cursor", label: "Cursor" },
  { value: "chatgpt", label: "ChatGPT" },
];

function isClient(value: string | null | undefined): value is Client {
  return clientOptions.some((option) => option.value === value);
}

/** The steps for one assistant, with the server's address and the token, or a placeholder for it. */
export function SetupSteps({ url, token }: { url: string; token?: string }) {
  const [client, setClient] = useState<Client>("claude-code");
  // Four names do not fit side by side on a phone, so the picker becomes a dropdown there instead of cutting them.
  const isNarrow = useIsNarrow();
  const code = setupCode(client, url, token ?? TOKEN_PLACEHOLDER);
  return (
    <ContentStack>
      {isNarrow ? (
        <Selector
          label="Assistant"
          options={clientOptions}
          value={client}
          onChange={(value) => { if (isClient(value)) setClient(value); }}
        />
      ) : (
        <SegmentedControl
          label="Assistant"
          value={client}
          onChange={(value) => { if (isClient(value)) setClient(value); }}
        >
          {clientOptions.map((option) => (
            <SegmentedControlItem key={option.value} value={option.value} label={option.label} />
          ))}
        </SegmentedControl>
      )}
      <Text as="p" color="secondary">
        {clientSteps[client]}
        {code.code.includes(TOKEN_PLACEHOLDER) && ` Replace ${TOKEN_PLACEHOLDER} with your token.`}
      </Text>
      <CodeBlock title={code.title} language={code.language} isWrapped code={code.code} />
    </ContentStack>
  );
}

function TokenState({ token }: { token: AiAssistantTokenRow }) {
  const lastUse = token.lastUsedAt
    ? <>Last used <DateText value={token.lastUsedAt} withTime /></>
    : token.state === "active" ? "Not used yet" : "Never used";
  if (token.state === "active") {
    return <LifecycleText kind="api_token" state="active" detail={<>Expires <DateText value={token.expiresAt} /> · {lastUse}</>} />;
  }
  return <LifecycleText kind="api_token" state={token.state} date={token.revokedAt ?? token.expiresAt} detail={lastUse} />;
}

function TokenTable({ tokens, onRevoke }: { tokens: AiAssistantTokenRow[]; onRevoke: (token: AiAssistantTokenRow) => void }) {
  const menu = (token: AiAssistantTokenRow) => token.state !== "revoked" && (
    <RowHoverActions>
      <MoreMenu
        data-ai-token-actions={token.id}
        alignment="end"
        label={`Actions for ${token.name} (${token.hint})`}
        items={[{ label: "Revoke", variant: "destructive" as const, onClick: () => onRevoke(token) }]}
      />
    </RowHoverActions>
  );
  const identity = (token: AiAssistantTokenRow, stacked: boolean) => (
    <ItemLines>
      <WrittenText><bdi>{token.name}</bdi></WrittenText>
      <InlineFacts
        items={[
          <MachineText key="hint" type="supporting" color="secondary">{token.hint}…</MachineText>,
          <>Created <DateText value={token.createdAt} /></>,
          token.allowsRecordChanges ? "Manage records" : token.allowsChanges ? "Comments and new tasks" : "Read only",
        ]}
      />
      {stacked && <TokenState token={token} />}
    </ItemLines>
  );
  const columns: TableColumn<AiAssistantTokenRow>[] = [
    { key: "token", header: "Token", width: proportional(2, { minWidth: 0 }), renderCell: (token) => identity(token, false) },
    { key: "state", header: "Status", width: proportional(1.5, { minWidth: 0 }), renderCell: (token) => <TokenState token={token} /> },
    { key: "actions", header: <VisuallyHidden>Actions</VisuallyHidden>, width: pixel(56), align: "end", renderCell: menu },
  ];
  const narrowColumns: TableColumn<AiAssistantTokenRow>[] = [{
    key: "token",
    header: "Token",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (token) => (
      <InlineRow vAlign="start" wrap="nowrap" fill="start" justify="between">
        {identity(token, true)}
        {menu(token)}
      </InlineRow>
    ),
  }];
  return (
    <RegisterTable
      kind="records"
      aria-label="Your AI assistant tokens"
      data={tokens}
      idKey="id"
      verticalAlign="middle"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function nameProblem(name: string) {
  const trimmed = name.trim();
  return !trimmed || [...trimmed].length > TITLE_MAX || /\p{Cc}/u.test(trimmed)
    ? `Enter a name of up to ${TITLE_MAX} characters.`
    : undefined;
}

function CreateTokenDrawer({ settings, busy, error, onClose, onSubmit }: {
  settings: AiAssistantAccess;
  busy: boolean;
  error?: string;
  onClose: () => void;
  onSubmit: (input: NewAiAssistantToken) => void;
}) {
  const { expiry } = settings;
  const [name, setName] = useState("");
  const [permission, setPermission] = useState<Permission>("read");
  const [expiresOn, setExpiresOn] = useState<string | undefined>(expiry.defaultExpiresOn);
  const [problem, setProblem] = useState<{ name?: string; expiresOn?: string }>({});
  const range = `Choose a date from ${formatDate(expiry.earliestExpiresOn)} to ${formatDate(expiry.latestExpiresOn)}.`;

  function submit() {
    const nameMessage = nameProblem(name);
    const dateMessage = !expiresOn || expiresOn < expiry.earliestExpiresOn || expiresOn > expiry.latestExpiresOn
      ? range
      : undefined;
    if (nameMessage || dateMessage || !expiresOn) {
      setProblem({ name: nameMessage, expiresOn: dateMessage });
      return;
    }
    onSubmit({ name: name.trim(), expiresOn, ...grants(settings.mayAllowChanges ? permission : "read") });
  }

  return (
    <FormDrawer
      title="Create AI assistant token"
      onClose={onClose}
      onSubmit={submit}
      submitLabel="Create token"
      isSubmitting={busy}
      isDirty={Boolean(name.trim()) || expiresOn !== expiry.defaultExpiresOn || permission !== "read"}
      error={error}
    >
      <TextInput
        label="Name"
        value={name}
        isDisabled={busy}
        hasAutoFocus
        placeholder="Claude Desktop"
        description="Use a name you’ll recognize in Activity."
        onChange={(value) => { setName(value); setProblem((current) => ({ ...current, name: undefined })); }}
        status={problem.name ? { type: "error", message: problem.name } : undefined}
      />
      <DateField
        label="Expires on (UTC)"
        value={expiresOn as ISODateString | undefined}
        isDisabled={busy}
        min={expiry.earliestExpiresOn as ISODateString}
        max={expiry.latestExpiresOn as ISODateString}
        description={`Access ends at the start of this day.`}
        onChange={(value) => { setExpiresOn(value); setProblem((current) => ({ ...current, expiresOn: undefined })); }}
        status={problem.expiresOn ? { type: "error", message: problem.expiresOn } : undefined}
      />
      {settings.mayAllowChanges && (
        <AssistantPermissions value={permission} onChange={setPermission} disabled={busy} />
      )}
      <Text as="p" color="secondary">
        Your role limits what the assistant can do. Activity logs every read and change. Copy the token when it appears.
      </Text>
    </FormDrawer>
  );
}

/** DESIGN.md pattern 12: the new token's value, shown once, with the steps that use it. */
function TokenValueDialog({ token, value, url, onClose }: {
  token: AiAssistantTokenRow;
  value: string;
  url: string;
  onClose: () => void;
}) {
  const [stored, setStored] = useState(false);
  const copyButton = useRef<HTMLButtonElement>(null);
  useEffect(() => { copyButton.current?.focus(); }, []);
  return (
    <InfoDialog
      title="New AI assistant token"
      subtitle={<bdi>{token.name}</bdi>}
      purpose="required"
      hasHeaderClose={false}
      onClose={() => undefined}
      footer={<Button label="Done" variant={stored ? "primary" : "secondary"} isDisabled={!stored} onClick={onClose} />}
    >
      <Banner
        status="warning"
        title="This token is shown only once"
        description="It cannot be shown again. If it is lost, revoke it and create a new one."
      />
      <SecretCard>
        <OneTimeValueField
          value={value}
          label="AI assistant token"
          copyLabel="Copy token"
          copiedAnnouncement="Token copied"
          copyFailedMessage="Could not copy the token. Select it and copy it manually."
          copyButtonRef={copyButton}
        />
      </SecretCard>
      <Text as="p" color="secondary">
        It {token.allowsChanges ? "reads this workspace and makes changes" : "reads this workspace"} as you, with your
        access, until the start of <DateText value={token.expiresAt} /> (UTC).
      </Text>
      <SetupSteps url={url} token={value} />
      <CheckboxInput label="I stored this token" value={stored} onChange={setStored} />
    </InfoDialog>
  );
}

type Task =
  | { kind: "create"; error?: string }
  | { kind: "revoke"; token: AiAssistantTokenRow; error?: string }
  | { kind: "value"; token: AiAssistantTokenRow; value: string };

/**
 * Settings, AI assistants (IAN-930): whether the workspace's MCP server is on, its address, the member's own
 * AI assistant tokens and the steps that connect Claude or Cursor. DESIGN.md pattern 2 (create in a form drawer),
 * pattern 11 (revoke from the row's menu, confirmed) and pattern 12 (the new value, shown once).
 */
export default function AiAssistantsView({ access, search = "", onNavigateSearch }: {
  access: WorkspaceAccess;
  /** The address's search: an assistant's sign-in (OAuth) arrives with its request in it. */
  search?: string;
  onNavigateSearch?: (search: string, options?: NavigateSearchOptions) => void;
}) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const key = aiAssistantKeys.access(access);
  const query = useQuery({
    queryKey: key,
    queryFn: ({ signal }) => readAiAssistantAccess(access, signal),
  });
  const [task, setTask] = useState<Task>();
  // A retry of the same token reuses its request ID, so a create that timed out after the server stored it is not made twice.
  const requestId = useRef<{ id: string; input: string } | undefined>(undefined);
  const canTurn = reachesSection(access, "aiAssistantAccess");

  const turn = useMutation({
    mutationFn: (enabled: boolean) => setAiAssistantAccess(access, enabled, withRequestTimeout()),
    onSuccess: (saved) => {
      queryClient.setQueryData(key, saved);
      toast.done(saved.enabled ? "AI assistant access turned on" : "AI assistant access turned off");
    },
    onError: () => toast.failed("Could not change AI assistant access. Try again."),
  });
  const create = useMutation({
    mutationFn: (input: NewAiAssistantToken) => {
      const same = JSON.stringify(input);
      if (requestId.current?.input !== same) requestId.current = { id: createRequestId(), input: same };
      return createAiAssistantToken(access, input, requestId.current.id, withRequestTimeout());
    },
    onSuccess: (created) => {
      requestId.current = undefined;
      queryClient.setQueryData<AiAssistantAccess>(key, (current) => current && {
        ...current,
        tokens: [created.token, ...current.tokens.filter((token) => token.id !== created.token.id)],
      });
      toast.done("AI assistant token created");
      setTask(created.value ? { kind: "value", token: created.token, value: created.value } : undefined);
    },
    onError: (error) => {
      const code = apiErrorCode(error);
      if (code === "request_id_reused") requestId.current = undefined;
      if (code === "ai_assistant_access_off") {
        void queryClient.invalidateQueries({ queryKey: key, exact: true });
        setTask(undefined);
        toast.failed("An administrator turned AI assistant access off.");
        return;
      }
      setTask({
        kind: "create",
        error: code === "ai_assistant_token_limit"
          ? "You have 20 active tokens, the most one person may hold. Revoke one you no longer use, then create this one."
          : "Could not create the token. Try again.",
      });
    },
  });
  const revoke = useMutation({
    mutationFn: (token: AiAssistantTokenRow) => revokeAiAssistantToken(access, token.id, withRequestTimeout()),
    onSuccess: (revoked) => {
      queryClient.setQueryData<AiAssistantAccess>(key, (current) => current && {
        ...current,
        tokens: current.tokens.map((token) => (token.id === revoked.id ? revoked : token)),
      });
      toast.done("AI assistant token revoked");
      setTask(undefined);
    },
    onError: (_, token) => setTask({ kind: "revoke", token, error: "Could not revoke the token. Try again." }),
  });

  if (query.isPending) return <WorkspacePending view="ai-assistants" />;
  if (!query.data) {
    return (
      <Page type="settings">
        <PageFailure
          kind="load"
          headingLevel={2}
          title="Could not load AI assistant access"
          isRetrying={query.isFetching}
          onRetry={() => void query.refetch()}
        />
      </Page>
    );
  }
  const settings = query.data;
  const url = serverAddress(settings.serverPath);
  const switchButton = canTurn && (
    <Button
      label={settings.enabled ? "Turn off" : "Turn on"}
      variant={settings.enabled ? "secondary" : "primary"}
      isLoading={turn.isPending}
      onClick={() => turn.mutate(!settings.enabled)}
    />
  );
  const createTask = task?.kind === "create" ? task : null;
  const revokeTask = task?.kind === "revoke" ? task : null;
  const valueTask = task?.kind === "value" ? task : null;
  const authorization = authorizationRequest(search);
  const overlays = (
    <>
      {authorization && (
        <AuthorizeDialog
          access={access}
          authorization={authorization}
          canTurnOn={canTurn}
          isTurningOn={turn.isPending}
          onTurnOn={() => turn.mutateAsync(true)}
          onDone={() => onNavigateSearch?.("?view=ai-assistants", { replace: true })}
        />
      )}
      <OverlayPresence value={createTask}>
        {(active) => (
          <CreateTokenDrawer
            settings={settings}
            busy={create.isPending}
            error={active.error}
            onClose={() => setTask(undefined)}
            onSubmit={(input) => create.mutate(input)}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={revokeTask}>
        {(active) => (
          <ConfirmDialog
            onClose={() => setTask(undefined)}
            title={`Revoke ${active.token.name}?`}
            description={active.token.allowsChanges
              ? "The assistant that uses it cannot read or change this workspace from now on. What it read and changed stays in Activity."
              : "The assistant that uses it cannot read this workspace from now on. What it read stays in Activity."}
            error={active.error}
            actionLabel={active.error ? "Retry" : "Revoke token"}
            isBusy={revoke.isPending}
            onConfirm={() => revoke.mutate(active.token)}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={valueTask}>
        {(active) => <TokenValueDialog token={active.token} value={active.value} url={url} onClose={() => setTask(undefined)} />}
      </OverlayPresence>
    </>
  );

  return (
    <Page type="settings" overlays={overlays} isBusy={query.isFetching}>
      <Region title="MCP server">
        <SettingRows aria-label="MCP server">
          <SettingRow
            label="Access for AI assistants"
            description={settings.changedBy && settings.changedAt
              ? <>Turned {settings.enabled ? "on" : "off"} by <bdi>{personName(settings.changedBy)}</bdi>, <DateText value={settings.changedAt} /></>
              : "Assistants see only what their member's role can see, and change nothing unless the member allows it."}
            value={(
              <InlineRow justify="end">
                <Text>{settings.enabled ? "On" : "Off"}</Text>
                {switchButton}
              </InlineRow>
            )}
          />
          {settings.enabled && (
            <SettingRow
              label="Server address"
              description="Streamable HTTP. Every tool call is recorded in Activity."
              value={<CopyInline value={url} label="server address"><MachineText>{url}</MachineText></CopyInline>}
            />
          )}
        </SettingRows>
      </Region>
      {settings.enabled ? (
        <>
          <Region
            title="Your tokens"
            description={`Each token acts as you, ${settings.requestsPerMinute} requests a minute at most.`}
            actions={(
              <Button
                label="Create token"
                variant="primary"
                onClick={() => { toast.clearFailures(); setTask({ kind: "create" }); }}
              />
            )}
          >
            {settings.tokens.length > 0 ? (
              <TokenTable tokens={settings.tokens} onRevoke={(token) => setTask({ kind: "revoke", token })} />
            ) : (
              <EmptyState
                variant="first-use"
                placement="region"
                hint="Create one for each assistant you connect, so you can revoke one without the others."
              >
                No tokens yet
              </EmptyState>
            )}
          </Region>
          <Region title="Connect an assistant">
            <SetupSteps url={url} />
          </Region>
        </>
      ) : (
        <EmptyState
          headingLevel={2}
          variant="first-use"
          placement="region"
          hint={canTurn
            ? "Turn it on to let members connect Claude or Cursor to this workspace with their own access."
            : "An administrator of this workspace can turn it on."}
        >
          AI assistant access is off
        </EmptyState>
      )}
    </Page>
  );
}
