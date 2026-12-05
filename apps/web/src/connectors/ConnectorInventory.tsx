import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import EmailDomainsCard from "../email-domains/EmailDomainsCard";
import { views } from "../workspace-nav";
import { WorkspacePending } from "../WorkspaceFeedback";
import { Mark } from "../ui/marks/Mark";
import ConnectorDrawer, { type DrawerTask } from "./ConnectorDrawer";
import ConnectorTable, { type ConnectorAction } from "./ConnectorTable";
import { providerDisplay } from "./providerDisplay";
import {
  type Connector, type ConnectorProvider, type ResourceCheck, type ResourceProblem, type Validation,
} from "./transport";
import { isFailure, useConnectorInventory, type Failure } from "./useConnectorInventory";
import { useActionToast } from "../ui/feedback";

export const VALIDATE_CONNECTORS_BUTTON_ID = "validate-connectors";
const NARROW_QUERY = "(width < 48rem)";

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
      <VStack gap={1} as="ul">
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
      </VStack>
    </VStack>
  );
}

export default function ConnectorInventory({ access, validateRequest, onAccessChange }: {
  access: WorkspaceAccess;
  validateRequest: number;
  onAccessChange: (error?: ApiError) => void;
}) {
  const vm = useConnectorInventory(access, onAccessChange);
  const toast = useActionToast();
  const isNarrow = useMediaQuery(NARROW_QUERY);
  const [task, setTask] = useState<Task>();
  const [error, setError] = useState("");
  const [result, setResult] = useState<Result>();
  const seenRequest = useRef(validateRequest);

  async function validate(connector: Connector) {
    setError("");
    const outcome = await vm.validate(connector.provider);
    if (isFailure(outcome)) {
      if (outcome.message) setError(outcome.message);
      return;
    }
    setResult({ provider: connector.provider, resources: outcome.resources });
  }

  useEffect(() => {
    if (validateRequest === seenRequest.current) return;
    seenRequest.current = validateRequest;
    const first = vm.connectors?.find((connector) => connector.actions.validate);
    if (first) void validate(first);
  }, [validateRequest]); // eslint-disable-line react-hooks/exhaustive-deps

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
    return <EmptyState title="Connectors unavailable" headingLevel={2}
      description="Could not confirm operator access to this workspace."
      actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />;
  }
  if (!vm.connectors && vm.status === "loading") return <WorkspacePending view="connectors" />;
  if (!vm.connectors) {
    return <Banner status="error" role="alert" title="Connectors could not be loaded."
      endContent={<Button label="Try again" variant="secondary" onClick={() => void vm.reload()} />} />;
  }
  if (vm.connectors.length === 0) {
    return (
      <VStack gap={4}>
        <EmptyState title="No connectors are enabled" headingLevel={2}
          description="Connectors are enabled by the deployment settings. The setup check lists what each one still needs."
          actions={<Button label="Open setup check" variant="secondary" href={views["setup-check"].href} />} />
        <EmailDomainsCard access={access} />
      </VStack>
    );
  }

  return (
    <VStack gap={4}>
      {vm.status === "error" && (
        <Banner status="error" role="alert" title="The latest connector state could not be loaded."
          endContent={<Button label="Try again" variant="secondary" onClick={() => void vm.reload()} />} />
      )}
      {error && <Banner status="error" role="alert" title={error} />}
      <Text type="supporting">{vm.connectors.length === 1 ? "1 connector" : `${vm.connectors.length} connectors`}</Text>
      <ConnectorTable connectors={vm.connectors} isNarrow={isNarrow} onAction={act} />
      <Link href={views["connector-coverage"].href} hasUnderline>What each connector would test</Link>
      {result && <ValidationResult result={result} />}
      <EmailDomainsCard access={access} />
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
