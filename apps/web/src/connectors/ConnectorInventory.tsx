import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import { useIsCompact, useIsNarrow } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { ContentStack, DividerRows, FilterBar, InlineRow, Page, PageFailure, Region } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { WorkspacePending } from "../WorkspaceFeedback";
import ConnectorDrawer, { type DrawerTask } from "./ConnectorDrawer";
import ConnectorTable, { type ConnectorAction, type ConnectorLayout } from "./ConnectorTable";
import { providerDisplay } from "./providerDisplay";
import {
  reconnectsOnOwnScreen,
  type Connector, type ConnectorProvider, type ResourceCheck, type ResourceProblem, type Validation,
} from "./transport";
import { useConnectorRows } from "./useConnectorRows";
import { isFailure, useConnectorInventory, type Failure } from "./useConnectorInventory";

const problemLabels: Record<ResourceProblem, string> = {
  missing_permission: "Not reachable: permission missing",
  credential_invalid: "Not reachable: credential refused",
  rate_limited: "Not checked: rate limited",
  unreachable: "Not reachable",
};

type Task =
  | { kind: DrawerTask; connector: Connector; error: string }
  | { kind: "disconnect"; connector: Connector; error: string };

type Result = { provider: ConnectorProvider; resources: ResourceCheck[] };

function disconnectDescription(provider: ConnectorProvider): string {
  const base = "No new run starts, including scheduled runs. Every earlier run, check and receipt stays readable and exportable.";
  if (provider === "google_workspace") {
    return `${base} You can reconnect later. Open Compliance also revokes the stored Google token and deletes it; reconnecting asks an operator to approve access in Google again.`;
  }
  if (provider === "jumpcloud") {
    return `${base} You can reconnect later. Open Compliance also deletes the sealed JumpCloud API key, saved connection and schedule; after reconnecting, connect JumpCloud again on the JumpCloud page.`;
  }
  if (reconnectsOnOwnScreen(provider)) {
    const label = providerDisplay[provider].label;
    return `${base} Stored credentials are deleted; reconnect on the ${label} page to collect again.`;
  }
  return `${base} You can reconnect later.`;
}

function ValidationResult({ result }: { result: Result }) {
  return (
    <Region
      title={`${providerDisplay[result.provider].label} validation`}
      mark={{ kind: "connector", id: result.provider }}
      headingId="connector-validation"
    >
      {result.resources.length === 0 && (
        <Text color="secondary">
          No repository is selected yet, so the App&apos;s installation was checked instead. The table shows what it answered.
        </Text>
      )}
      {result.resources.length > 0 && (
        <DividerRows kind="log">
          {result.resources.map((check) => (
            <InlineRow key={check.resource}>
              <Icon icon={check.reachable ? "check" : "warning"} size="sm" color={check.reachable ? "secondary" : "warning"} />
              <Text><Code size="inherit">{check.resource}</Code></Text>
              <Text type="supporting">{check.reachable ? "Reachable" : problemLabels[check.problem ?? "unreachable"]}</Text>
              {check.missingPermissions.length > 0 && (
                <Text type="supporting">Needs {check.missingPermissions.join(", ")}</Text>
              )}
            </InlineRow>
          ))}
        </DividerRows>
      )}
    </Region>
  );
}

export default function ConnectorInventory({ access, search = "", onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search?: string;
  onNavigateSearch?: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const vm = useConnectorInventory(access, onAccessChange);
  const { rows, failed: unreadOwn, retry: retryOwn } = useConnectorRows(access, vm.connectors);
  const toast = useActionToast();
  const isStacked = useIsNarrow();
  const isCompact = useIsCompact();
  const layout: ConnectorLayout = isStacked ? "narrow" : isCompact ? "medium" : "wide";
  const [task, setTask] = useState<Task>();
  const [error, setError] = useState("");
  const [result, setResult] = useState<Result>();
  const query = new URLSearchParams(search).get("q") ?? "";
  const needle = query.trim().toLowerCase();
  const filteredRows = needle
    ? rows.filter((row) => {
      const display = providerDisplay[row.provider];
      return `${display.label} ${display.resources} ${row.provider.replaceAll("_", " ")}`.toLowerCase().includes(needle);
    })
    : rows;
  const countText = needle
    ? `${filteredRows.length} of ${rows.length} ${rows.length === 1 ? "connector" : "connectors"}`
    : (rows.length === 1 ? "1 connector" : `${rows.length} connectors`);

  function updateSearch(next: string) {
    if (!onNavigateSearch) return;
    const params = new URLSearchParams();
    params.set("view", "connectors");
    if (next) params.set("q", next);
    onNavigateSearch(`?${params.toString()}`, { replace: true, settled: true });
  }
  // The page's one header action validates the first connector the inventory lets an operator validate.
  const validatable = vm.connectors?.find((connector) => connector.actions.validate);

  async function validate(connector: Connector) {
    setError("");
    const outcome = await vm.validate(connector.provider);
    if (isFailure(outcome)) {
      if (outcome.message) setError(outcome.message);
      return;
    }
    setResult({ provider: connector.provider, resources: outcome.resources });
  }

  function act(connector: Connector, action: ConnectorAction) {
    setError("");
    if (action === "validate") void validate(connector);
    else if (action === "reconnect") void reconnect(connector);
    else setTask({ kind: action, connector, error: "" });
  }

  async function reconnect(connector: Connector) {
    if (reconnectsOnOwnScreen(connector.provider)) return;
    const outcome = await vm.setConnected(connector.provider, true);
    if (isFailure(outcome)) {
      if (outcome.message) setError(outcome.message);
      return;
    }
    toast.done(
      connector.provider === "jumpcloud"
        ? "JumpCloud reconnected. Connect it again on the JumpCloud page to seal the API key and resume runs."
        : `${providerDisplay[connector.provider].label} is connected again.`,
    );
  }

  async function save(apply: () => Promise<Connector | Validation | Failure>, done: string) {
    if (!task) return;
    const outcome = await apply();
    if (isFailure(outcome)) {
      if (outcome.message) setTask({ ...task, error: outcome.message });
      return;
    }
    if ("connector" in outcome) setResult({ provider: task.connector.provider, resources: outcome.resources });
    setTask(undefined);
    toast.done(done);
  }

  if (vm.status === "unavailable") {
    return (
      <Page type="register">
        <PageFailure
          kind="denied"
          headingLevel={2}
          title="Connectors unavailable"
          description="Could not confirm operator access to this workspace. Ask an operator of this workspace for access."
          action={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }
  if (!vm.connectors && vm.status === "loading") return <WorkspacePending view="connectors" />;
  const retry = () => {
    if (vm.status === "error") void vm.reload();
    retryOwn();
  };
  if (!vm.connectors) {
    return (
      <Page type="register">
        <PageFailure
          kind="load"
          title="Connectors could not be loaded."
          onRetry={retry}
        />
      </Page>
    );
  }

  const notice = (vm.status === "error" || unreadOwn.length > 0 || error) ? (
    <ContentStack>
      {(vm.status === "error" || unreadOwn.length > 0) && (
        <PageFailure
          kind="load"
          title="The latest connector state could not be loaded."
          description={unreadOwn.length > 0
            ? `${new Intl.ListFormat("en").format(unreadOwn.map((provider) => providerDisplay[provider].label))} could not be read.`
            : undefined}
          onRetry={retry}
        />
      )}
      {error && <Banner status="error" role="alert" title={error} />}
    </ContentStack>
  ) : undefined;

  const overlays = (
    <>
      <OverlayPresence value={task && (task.kind === "scope" || task.kind === "rotate") ? task : null}>
        {(activeTask) => (
          <ConnectorDrawer task={activeTask.kind} connector={activeTask.connector} busy={vm.busy} error={activeTask.error}
            onClose={() => setTask(undefined)}
            onScope={(resources) => void save(() => vm.changeScope(activeTask.connector.provider, resources), "Scope saved.")}
            onRotate={(reference) => void save(() => vm.rotate(activeTask.connector.provider, reference),
              "Secret reference rotated. The next run uses it.")} />
        )}
      </OverlayPresence>
      <OverlayPresence value={task?.kind === "disconnect" ? task : null}>
        {(activeTask) => (
          <ConfirmDialog
            onClose={() => setTask(undefined)}
            title={`Disconnect ${providerDisplay[activeTask.connector.provider].label}?`}
            description={disconnectDescription(activeTask.connector.provider)}
            actionLabel="Disconnect"
            isBusy={vm.busy}
            error={activeTask.error || undefined}
            onConfirm={() => void save(() => vm.setConnected(activeTask.connector.provider, false),
              `${providerDisplay[activeTask.connector.provider].label} is disconnected.`)}
          />
        )}
      </OverlayPresence>
    </>
  );

  return (
    <Page
      type="register"
      actions={validatable ? (
        <Button label={`Validate ${providerDisplay[validatable.provider].label}`} variant="primary"
          onClick={() => void validate(validatable)} />
      ) : undefined}
      notice={notice}
      overlays={overlays}
    >
      <ContentStack>
        <FilterBar label="Filter connectors" count={countText}>
          <TextInput
            label="Search connectors"
            isLabelHidden
            placeholder="Search connectors"
            startIcon="search"
            hasClear
            value={query}
            onChange={updateSearch}
          />
        </FilterBar>
        <ConnectorTable
          rows={filteredRows}
          layout={layout}
          onAction={act}
          emptyState={(
            <EmptyState
              title="No connectors match"
              headingLevel={2}
              isCompact
              description="Change or clear the search to see more connectors."
              actions={<Button label="Clear search" variant="secondary" onClick={() => updateSearch("")} />}
            />
          )}
        />
      </ContentStack>
      {result && <ValidationResult result={result} />}
    </Page>
  );
}
