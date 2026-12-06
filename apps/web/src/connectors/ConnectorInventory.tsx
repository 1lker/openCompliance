import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { PageHeaderActions } from "../ui/PageHeader";
import { views } from "../workspace-nav";
import { WorkspacePending } from "../WorkspaceFeedback";
import { Mark } from "../ui/marks/Mark";
import ConnectorDrawer, { type DrawerTask } from "./ConnectorDrawer";
import ConnectorTable, { type ConnectorAction, type ConnectorLayout } from "./ConnectorTable";
import { providerDisplay } from "./providerDisplay";
import {
  type Connector, type ConnectorProvider, type ResourceCheck, type ResourceProblem, type Validation,
} from "./transport";
import { useConnectorRows } from "./useConnectorRows";
import { isFailure, useConnectorInventory, type Failure } from "./useConnectorInventory";
import { useActionToast } from "../ui/feedback";

/** The two breakpoints of DESIGN.md 4.8, in `rem`: the table keeps its columns from the first and gains the rest from the second. */
const STACKED_QUERY = "(width < 40rem)";
const WIDE_QUERY = "(width >= 64rem)";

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

function ValidationResult({ result }: { result: Result }) {
  return (
    <VStack gap={2} as="section" aria-labelledby="connector-validation">
      <Mark kind="connector" id={result.provider} size="lg">
        <Heading level={2} id="connector-validation">{providerDisplay[result.provider].label} validation</Heading>
      </Mark>
      {result.resources.length === 0 && (
        <Text type="supporting">
          No repository is selected yet, so the App&apos;s installation was checked instead. The table shows what it answered.
        </Text>
      )}
      {result.resources.length > 0 && <VStack gap={1} as="ul">
        {result.resources.map((check) => (
          <li key={check.resource}>
            <HStack gap={1.5} vAlign="center" wrap="wrap">
              <Icon icon={check.reachable ? "check" : "warning"} size="sm" color={check.reachable ? "secondary" : "warning"} />
              <Text><Code size="inherit">{check.resource}</Code></Text>
              <Text type="supporting">{check.reachable ? "Reachable" : problemLabels[check.problem ?? "unreachable"]}</Text>
              {check.missingPermissions.length > 0 && (
                <Text type="supporting">Needs {check.missingPermissions.join(", ")}</Text>
              )}
            </HStack>
          </li>
        ))}
      </VStack>}
    </VStack>
  );
}

export default function ConnectorInventory({ access, onAccessChange }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const vm = useConnectorInventory(access, onAccessChange);
  const { rows, failed: unreadOwn, retry: retryOwn } = useConnectorRows(access, vm.connectors, onAccessChange);
  const toast = useActionToast();
  const isStacked = useMediaQuery(STACKED_QUERY);
  const isWide = useMediaQuery(WIDE_QUERY);
  const layout: ConnectorLayout = isStacked ? "narrow" : isWide ? "wide" : "medium";
  const [task, setTask] = useState<Task>();
  const [error, setError] = useState("");
  const [result, setResult] = useState<Result>();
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
    const outcome = await vm.setConnected(connector.provider, true);
    if (isFailure(outcome)) {
      if (outcome.message) setError(outcome.message);
      return;
    }
    toast.done(`${providerDisplay[connector.provider].label} is connected again.`);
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
      <Banner status="warning" role="alert" title={<Heading level={2}>Connectors unavailable</Heading>}
        description="Could not confirm operator access to this workspace. Ask an operator of this workspace for access."
        endContent={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />
    );
  }
  if (!vm.connectors && vm.status === "loading") return <WorkspacePending view="connectors" />;
  const retry = () => {
    if (vm.status === "error") void vm.reload();
    retryOwn();
  };
  if (!vm.connectors) {
    return <Banner status="error" role="alert" title="Connectors could not be loaded."
      endContent={<Button label="Retry" variant="secondary" onClick={retry} />} />;
  }

  return (
    <VStack gap={4}>
      {validatable && (
        <PageHeaderActions>
          <Button label={`Validate ${providerDisplay[validatable.provider].label}`} variant="primary"
            onClick={() => void validate(validatable)} />
        </PageHeaderActions>
      )}
      {(vm.status === "error" || unreadOwn.length > 0) && (
        <Banner status="error" role="alert" title="The latest connector state could not be loaded."
          description={unreadOwn.length > 0
            ? `${new Intl.ListFormat("en").format(unreadOwn.map((provider) => providerDisplay[provider].label))} could not be read.`
            : undefined}
          endContent={<Button label="Retry" variant="secondary" onClick={retry} />} />
      )}
      {error && <Banner status="error" role="alert" title={error} />}
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <Text type="supporting" hasTabularNumbers>{rows.length === 1 ? "1 connector" : `${rows.length} connectors`}</Text>
        {access.workspaceId !== "demo" && (
          <Link href={views["connector-coverage"].href} hasUnderline>What each connector would test</Link>
        )}
      </HStack>
      <ConnectorTable rows={rows} layout={layout} onAction={act} />
      {result && <ValidationResult result={result} />}
      {task && (task.kind === "scope" || task.kind === "rotate") && (
        <ConnectorDrawer task={task.kind} connector={task.connector} busy={vm.busy} error={task.error}
          onClose={() => setTask(undefined)}
          onScope={(resources) => void save(() => vm.changeScope(task.connector.provider, resources), "Scope saved.")}
          onRotate={(reference) => void save(() => vm.rotate(task.connector.provider, reference),
            "Secret reference rotated. The next run uses it.")} />
      )}
      {task?.kind === "disconnect" && (
        <AlertDialog isOpen
          onOpenChange={(open) => { if (!open && !vm.busy) setTask(undefined); }}
          title={`Disconnect ${providerDisplay[task.connector.provider].label}?`}
          description={[
            task.error,
            "No new run starts, including scheduled runs. Every earlier run, check and receipt stays readable and exportable. You can reconnect later.",
            task.connector.provider === "google_workspace"
              ? "Open Compliance also revokes the stored Google token and deletes it; reconnecting asks an operator to approve access in Google again."
              : "",
          ].filter(Boolean).join(" ")}
          actionLabel="Disconnect" isActionLoading={vm.busy}
          onAction={() => void save(() => vm.setConnected(task.connector.provider, false),
            `${providerDisplay[task.connector.provider].label} is disconnected.`)} />
      )}
    </VStack>
  );
}
