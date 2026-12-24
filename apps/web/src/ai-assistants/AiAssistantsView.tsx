import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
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
import { memberLabel } from "../members/memberText";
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
const clients = ["claude-code", "claude-desktop", "cursor", "chatgpt"] as const;
type Client = typeof clients[number];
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
        title: translate("assistants.setup.terminal"),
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
      return { language: "text", title: translate("assistants.setup.url"), code: url };
  }
}

function isClient(value: string | null | undefined): value is Client {
  return clients.some((client) => client === value);
}

/** The steps for one assistant, with the server's address and the token, or a placeholder for it. */
export function SetupSteps({ url, token }: { url: string; token?: string }) {
  const { t } = useTranslation("workspace-admin");
  const clientOptions = clients.map((value) => ({ value, label: t(`assistants.clients.${value}`) }));
  const [client, setClient] = useState<Client>("claude-code");
  // Four names do not fit side by side on a phone, so the picker becomes a dropdown there instead of cutting them.
  const isNarrow = useIsNarrow();
  const code = setupCode(client, url, token ?? TOKEN_PLACEHOLDER);
  return (
    <ContentStack>
      {isNarrow ? (
        <Selector
          label={t("assistants.setup.assistant")}
          options={clientOptions}
          value={client}
          onChange={(value) => { if (isClient(value)) setClient(value); }}
        />
      ) : (
        <SegmentedControl
          label={t("assistants.setup.assistant")}
          value={client}
          onChange={(value) => { if (isClient(value)) setClient(value); }}
        >
          {clientOptions.map((option) => (
            <SegmentedControlItem key={option.value} value={option.value} label={option.label} />
          ))}
        </SegmentedControl>
      )}
      <Text as="p" color="secondary">
        {t(`assistants.steps.${client}`)}
        {code.code.includes(TOKEN_PLACEHOLDER) && <>{" "}{t("assistants.steps.replace", { placeholder: TOKEN_PLACEHOLDER })}</>}
      </Text>
      <CodeBlock title={code.title} language={code.language} isWrapped code={code.code} />
    </ContentStack>
  );
}

function TokenState({ token }: { token: AiAssistantTokenRow }) {
  const { t } = useTranslation("workspace-admin");
  const lastUse = token.lastUsedAt
    ? <Trans ns="workspace-admin" i18nKey="assistants.tokens.lastUsed" components={{ date: <DateText value={token.lastUsedAt} withTime /> }} />
    : token.state === "active" ? t("assistants.tokens.notUsed") : t("assistants.tokens.neverUsed");
  if (token.state === "active") {
    const expiry = <Trans ns="workspace-admin" i18nKey="assistants.tokens.expires" components={{ date: <DateText value={token.expiresAt} /> }} />;
    return <LifecycleText kind="api_token" state="active" detail={<>{expiry} · {lastUse}</>} />;
  }
  return <LifecycleText kind="api_token" state={token.state} date={token.revokedAt ?? token.expiresAt} detail={lastUse} />;
}

function TokenTable({ tokens, onRevoke }: { tokens: AiAssistantTokenRow[]; onRevoke: (token: AiAssistantTokenRow) => void }) {
  const { t } = useTranslation("workspace-admin");
  const menu = (token: AiAssistantTokenRow) => token.state !== "revoked" && (
    <RowHoverActions>
      <MoreMenu
        data-ai-token-actions={token.id}
        alignment="end"
        label={t("assistants.tokens.actionLabel", { name: token.name, hint: token.hint })}
        items={[{ label: t("assistants.tokens.revoke"), variant: "destructive" as const, onClick: () => onRevoke(token) }]}
      />
    </RowHoverActions>
  );
  const identity = (token: AiAssistantTokenRow, stacked: boolean) => (
    <ItemLines>
      <WrittenText><bdi>{token.name}</bdi></WrittenText>
      <InlineFacts
        items={[
          <MachineText key="hint" type="supporting" color="secondary">{token.hint}…</MachineText>,
          <Trans ns="workspace-admin" i18nKey="assistants.tokens.createdOn" components={{ date: <DateText value={token.createdAt} /> }} />,
          token.allowsExtendedRecords ? t("assistants.permission.extended") : token.allowsRecordChanges ? t("assistants.permission.manage") : token.allowsChanges ? t("assistants.permission.comment") : t("assistants.permission.read"),
        ]}
      />
      {stacked && <TokenState token={token} />}
    </ItemLines>
  );
  const columns: TableColumn<AiAssistantTokenRow>[] = [
    { key: "token", header: t("assistants.tokens.token"), width: proportional(2, { minWidth: 0 }), renderCell: (token) => identity(token, false) },
    { key: "state", header: t("assistants.tokens.status"), width: proportional(1.5, { minWidth: 0 }), renderCell: (token) => <TokenState token={token} /> },
    { key: "actions", header: <VisuallyHidden>{t("assistants.tokens.actions")}</VisuallyHidden>, width: pixel(56), align: "end", renderCell: menu },
  ];
  const narrowColumns: TableColumn<AiAssistantTokenRow>[] = [{
    key: "token",
    header: t("assistants.tokens.token"),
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
      aria-label={t("assistants.tokens.table")}
      data={tokens}
      idKey="id"
      verticalAlign="middle"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function invalidName(name: string) {
  const trimmed = name.trim();
  return !trimmed || [...trimmed].length > TITLE_MAX || /\p{Cc}/u.test(trimmed);
}

function CreateTokenDrawer({ settings, busy, error, onClose, onSubmit }: {
  settings: AiAssistantAccess;
  busy: boolean;
  error?: string;
  onClose: () => void;
  onSubmit: (input: NewAiAssistantToken) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const { expiry } = settings;
  const [name, setName] = useState("");
  const [permission, setPermission] = useState<Permission>("read");
  const [expiresOn, setExpiresOn] = useState<string | undefined>(expiry.defaultExpiresOn);
  const [problem, setProblem] = useState<{ name?: boolean; expiresOn?: boolean }>({});
  const range = t("assistants.tokens.range", {
    from: formatDate(expiry.earliestExpiresOn), to: formatDate(expiry.latestExpiresOn),
  });

  function submit() {
    const nameError = invalidName(name);
    const dateError = !expiresOn || expiresOn < expiry.earliestExpiresOn || expiresOn > expiry.latestExpiresOn;
    if (nameError || dateError || !expiresOn) {
      setProblem({ name: nameError, expiresOn: dateError });
      return;
    }
    onSubmit({ name: name.trim(), expiresOn, ...grants(settings.mayAllowChanges ? permission : "read") });
  }

  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      title={t("assistants.tokens.createTitle")}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("assistants.tokens.create")}
      isSubmitting={busy}
      isDirty={Boolean(name.trim()) || expiresOn !== expiry.defaultExpiresOn || permission !== "read"}
      error={error}
    >
      <TextInput
        label={t("assistants.tokens.name")}
        value={name}
        isDisabled={busy}
        hasAutoFocus
        placeholder={t("assistants.clients.claude-desktop")}
        onChange={(value) => { setName(value); setProblem((current) => ({ ...current, name: undefined })); }}
        status={problem.name ? { type: "error", message: t("assistants.tokens.invalidName", { limit: formatInlineCount(TITLE_MAX) }) } : undefined}
      />
      <DateField
        label={t("assistants.tokens.expiry")}
        value={expiresOn as ISODateString | undefined}
        isDisabled={busy}
        min={expiry.earliestExpiresOn as ISODateString}
        max={expiry.latestExpiresOn as ISODateString}
        labelTooltip={t("assistants.tokens.expiryHint")}
        onChange={(value) => { setExpiresOn(value); setProblem((current) => ({ ...current, expiresOn: undefined })); }}
        status={problem.expiresOn ? { type: "error", message: range } : undefined}
      />
      {settings.mayAllowChanges && (
        <AssistantPermissions value={permission} onChange={setPermission} disabled={busy} />
      )}
      <Text as="p" color="secondary">
        {t("assistants.tokens.roleHint")}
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
  const { t } = useTranslation("workspace-admin");
  const [stored, setStored] = useState(false);
  const copyButton = useRef<HTMLButtonElement>(null);
  useEffect(() => { copyButton.current?.focus(); }, []);
  return (
    <InfoDialog
      title={t("assistants.tokens.new")}
      subtitle={<bdi>{token.name}</bdi>}
      purpose="required"
      hasHeaderClose={false}
      onClose={() => undefined}
      footer={<Button label={t("assistants.tokens.done")} variant={stored ? "primary" : "secondary"} isDisabled={!stored} onClick={onClose} />}
      confirmation={<CheckboxInput label={t("assistants.tokens.stored")} value={stored} onChange={setStored} />}
    >
      <Banner
        status="warning"
        title={t("assistants.tokens.once")}
        description={t("assistants.tokens.onceHint")}
      />
      <SecretCard>
        <OneTimeValueField
          value={value}
          label={t("assistants.tokens.secret")}
          copyLabel={t("assistants.tokens.copy")}
          copiedAnnouncement={t("assistants.tokens.copied")}
          copyFailedMessage={t("assistants.tokens.copyFailed")}
          copyButtonRef={copyButton}
        />
      </SecretCard>
      <Text as="p" color="secondary">
        <Trans ns="workspace-admin"
          i18nKey={token.allowsChanges ? "assistants.tokens.untilChange" : "assistants.tokens.untilRead"}
          components={{ date: <DateText value={token.expiresAt} /> }}
        />
      </Text>
      <SetupSteps url={url} token={value} />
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
  const { t } = useTranslation("workspace-admin");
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
      toast.done(saved.enabled ? t("assistants.turnedOn") : t("assistants.turnedOff"));
    },
    onError: () => toast.failed(t("assistants.failed")),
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
      toast.done(t("assistants.tokens.created"));
      setTask(created.value ? { kind: "value", token: created.token, value: created.value } : undefined);
    },
    onError: (error) => {
      const code = apiErrorCode(error);
      if (code === "request_id_reused") requestId.current = undefined;
      if (code === "ai_assistant_access_off") {
        void queryClient.invalidateQueries({ queryKey: key, exact: true });
        setTask(undefined);
        toast.failed(t("assistants.adminOff"));
        return;
      }
      setTask({
        kind: "create",
        error: code === "ai_assistant_token_limit"
          ? "assistants.tokens.limit"
          : "assistants.tokens.createFailed",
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
      toast.done(t("assistants.tokens.revoked"));
      setTask(undefined);
    },
    onError: (_, token) => setTask({ kind: "revoke", token, error: "assistants.tokens.revokeFailed" }),
  });

  if (query.isPending) return <WorkspacePending view="ai-assistants" />;
  if (!query.data) {
    return (
      <Page type="settings">
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("assistants.loadFailed")}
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
      label={settings.enabled ? t("assistants.turnOff") : t("assistants.turnOn")}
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
            error={active.error ? t(active.error, { limit: formatInlineCount(20) }) : undefined}
            onClose={() => setTask(undefined)}
            onSubmit={(input) => create.mutate(input)}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={revokeTask}>
        {(active) => (
          <ConfirmDialog
            cancelLabel={t("cancel")}
            onClose={() => setTask(undefined)}
            title={t("assistants.tokens.revokeName", { name: active.token.name })}
            description={active.token.allowsChanges
              ? t("assistants.tokens.revokeChanges")
              : t("assistants.tokens.revokeRead")}
            error={active.error ? t(active.error) : undefined}
            actionLabel={active.error ? t("assistants.tokens.retry") : t("assistants.tokens.revokeToken")}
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
      <Region title={t("assistants.server")}>
        <SettingRows aria-label={t("assistants.server")}>
          <SettingRow
            keepValueWhole
            label={t("assistants.access")}
            description={(
              <>
                {(!settings.enabled || !settings.changedBy) && t("assistants.accessHint")}
                {!settings.enabled && !canTurn && <> {t("assistants.adminHint")}</>}
                {settings.changedBy && settings.changedAt && (
                  <>
                    {" "}
                    <Trans ns="workspace-admin"
                      i18nKey={settings.enabled ? "assistants.enabledBy" : "assistants.disabledBy"}
                      components={{
                        member: <bdi>{memberLabel(settings.changedBy)}</bdi>,
                        date: <DateText value={settings.changedAt} />,
                      }}
                    />
                  </>
                )}
              </>
            )}
            value={(
              <InlineRow justify="end">
                <Text>{settings.enabled ? t("assistants.on") : t("assistants.off")}</Text>
                {switchButton}
              </InlineRow>
            )}
          />
          {settings.enabled && (
            <SettingRow
              label={t("assistants.address")}
              labelTooltip={t("assistants.addressHint")}
              value={<CopyInline value={url} label={t("assistants.addressLabel")}><MachineText>{url}</MachineText></CopyInline>}
            />
          )}
        </SettingRows>
      </Region>
      {settings.enabled && (
        <>
          <Region
            title={t("assistants.tokens.title")}
            description={t("assistants.tokens.rate", {
              count: settings.requestsPerMinute, value: formatInlineCount(settings.requestsPerMinute),
            })}
            actions={(
              <Button
                label={t("assistants.tokens.create")}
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
                hint={t("assistants.tokens.emptyHint")}
              >
                {t("assistants.tokens.empty")}
              </EmptyState>
            )}
          </Region>
          <Region title={t("assistants.connect")}>
            <SetupSteps url={url} />
          </Region>
        </>
      )}
    </Page>
  );
}
