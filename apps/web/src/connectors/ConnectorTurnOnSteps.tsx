import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { connectorCoverageKeys } from "../connector-coverage/queries";
import { GuardedReloadButton } from "../routes/GuardedReloadButton";
import { Actions, InlineRow, PageFailure, Region, Rows, TightStack } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { connectorSettingsQueryOptions } from "./connectorSettings";
import { providerDisplay } from "./providerDisplay";
import {
  HOST_SECRETS_DIRECTORY, HOST_SETTINGS_FILE, connectorComposeLines, connectorCredentialOverlays, connectorRedirectPath,
  connectorSettingLines, hasSecretFile, redirectRefused, serverSetupQueryOptions,
} from "./serverSetup";
import { testSetupConnection } from "./testSetupConnection";
import type { ConnectorProvider } from "./transport";

/** The heading of the steps a server administrator follows to turn a connector on. */
export const TURN_ON_TITLE = "How to turn it on";

/** How a connector's credentials are made, where the page itself offers the first step. */
const CREDENTIAL_STEPS: Partial<Record<ConnectorProvider, string>> = {
  github: "Choose Create GitHub App above, save the private key GitHub shows once, and install the App on the repositories in scope.",
};

type Instruction = { label: string; code?: string };

function SetupGuide({ access, provider, initialStep, steps }: {
  access: WorkspaceAccess;
  provider: ConnectorProvider;
  initialStep: number;
  steps: Instruction[];
}) {
  const label = providerDisplay[provider].label;
  const last = steps.length - 1;
  const [current, setCurrent] = useState(initialStep);
  const headings = useRef<(HTMLHeadingElement | null)[]>([]);
  const client = useQueryClient();
  const test = useMutation({
    mutationFn: () => testSetupConnection(access, provider),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: connectorCoverageKeys.view(access), exact: true });
    },
  });

  function move(index: number) {
    test.reset();
    setCurrent(index);
    headings.current[index]?.focus();
  }

  return (
    <Region title={TURN_ON_TITLE}>
      <Rows listStyle="decimal" aria-label={`Steps to turn on ${label}`}>
        {steps.map(({ label: instruction, code }, index) => (
          <ListItem key={instruction} align="start"
            label={(
              <Heading level={3} ref={(element) => { headings.current[index] = element; }} tabIndex={-1}
                aria-current={current === index ? "step" : undefined}>
                {current === index && `Step ${index + 1} of ${steps.length} · `}{instruction}
              </Heading>
            )}
            description={(
              <TightStack>
                {code && <CodeBlock code={code} isWrapped />}
                {current === index && (
                  <Actions>
                    {current > 0 && (
                      <Button label="Back" variant="secondary" isDisabled={test.isPending} onClick={() => move(index - 1)} />
                    )}
                    {current < last ? (
                      <Button label="Continue" variant="secondary" onClick={() => move(index + 1)} />
                    ) : (
                      <Button label="Test connection" variant="secondary" isLoading={test.isPending} onClick={() => test.mutate()} />
                    )}
                  </Actions>
                )}
              </TightStack>
            )}
          />
        ))}
      </Rows>
      {test.isError && (
        <Banner status="error" role="alert" title={`Could not verify ${label}`}
          description="Check the server settings and read permissions, then test the connection again." />
      )}
      {test.data && (
        <TightStack>
          <InlineRow role="status">
            {test.data.state && <ConnectorHealthText state={test.data.state} />}
            <Text>{test.data.detail ?? (test.data.state === "verified" ? "Connection verified."
              : test.data.state === "not_configured" ? "Check the settings and restart the server, then try again."
                : "Review the credentials and read permissions on the connection page.")}</Text>
          </InlineRow>
          {(test.data.state === null || test.data.state === "verified") && (
            <Actions><GuardedReloadButton label={`Reload ${label} connection`} /></Actions>
          )}
        </TightStack>
      )}
    </Region>
  );
}

/**
 * The steps that turn a connector on, for an operator of a private workspace whose server does not have it yet:
 * the provider's read-only credentials, the redirect address the server
 * builds from its own origin where the provider asks for one, then what the server needs. A server set up by the
 * one-step cloud install gets the secret file's place, the `OC_CONNECTORS` line and `sudo opencompliance update`; a
 * server run from hand-written Compose files gets the Compose files to add to the ones it already starts with (never a
 * whole command, which would drop the files it uses today). A connector with several kinds of credentials lists one
 * line per kind, each with what it is for. The list waits for the server's answer, so it never renumbers. The setting names stay in the setup
 * guide; this page names only what a person copies.
 */
export function ConnectorTurnOnSteps({ provider, access }: { provider: ConnectorProvider; access: WorkspaceAccess }) {
  const label = providerDisplay[provider].label;
  const server = useQuery(serverSetupQueryOptions(access));
  const settings = useQuery(connectorSettingsQueryOptions(access, provider));
  if (server.isPending || settings.isPending) return <RegionSkeleton label="Loading server setup" />;
  if (server.isError) {
    return (
      <Region title={TURN_ON_TITLE}>
        <PageFailure kind="load" title="Could not load server setup" onRetry={() => void server.refetch()} />
      </Region>
    );
  }

  const { origin, hostInstall } = server.data;
  const redirectPath = connectorRedirectPath(provider);
  const refused = redirectRefused(provider, origin);
  const { pick, overlays } = connectorCredentialOverlays(provider, origin);
  const choose = overlays.length > 1 && pick === "one";
  const combine = overlays.length > 1 && pick === "any";
  const secretFile = hasSecretFile(provider);

  const steps: Instruction[] = [{
    label: refused
      ? `${label} sends people back only to an HTTPS address, and this server answers on HTTP. Create a ${label} token instead, as the setup guide describes.`
      : (CREDENTIAL_STEPS[provider] ?? `Create read-only ${label} credentials, as the setup guide describes.`),
  }];
  if (redirectPath && !refused) {
    steps.push({ label: `Add this redirect address to the ${label} app:`, code: origin + redirectPath });
  }
  const settingsStep = steps.length;
  if (hostInstall) {
    if (secretFile) {
      steps.push({
        label: "Copy each secret file to the server, readable only by Open Compliance:",
        code: `sudo install -o 10001 -g 10001 -m 0400 <file> ${HOST_SECRETS_DIRECTORY}`,
      });
    }
    steps.push({
      label: secretFile
        ? `Add the ${label} settings the setup guide lists to the server's settings file, each file setting pointing at the copied file:`
        : `Add the ${label} settings the setup guide lists to the server's settings file:`,
      code: HOST_SETTINGS_FILE,
    }, {
      label: choose
        ? `In the same file, name ${label} with the line for the credentials you made. Add it to an existing OC_CONNECTORS line, separated by a space:`
        : `In the same file, name ${label}. Add it to an existing OC_CONNECTORS line, separated by a space:`,
      code: connectorSettingLines(provider, origin),
    }, { label: "Apply the change:", code: "sudo opencompliance update" });
  } else {
    steps.push({
      label: secretFile
        ? `Add the ${label} settings the setup guide lists to the server's settings, and keep each secret in a file outside the checkout.`
        : `Add the ${label} settings the setup guide lists to the server's settings.`,
    }, {
      label: choose
        ? `Add these Compose files to the ones the server already starts with, keeping only the ${label} line for the credentials you made, then restart it:`
        : combine
          ? `Add these Compose files to the ones the server already starts with, leaving out the ${label} lines you do not use, then restart it:`
          : "Add these Compose files to the ones the server already starts with, then restart it:",
      code: connectorComposeLines(provider, origin),
    });
  }
  steps.push({ label: `Test the ${label} connection after the server restarts.` });

  // Only server-observable changes count as progress. Reading an instruction cannot prove
  // that an operator created a credential or restarted the server.
  const saved = settings.data;
  const started = saved && !saved.turnedOff && saved.fields.some((field) => field.source !== "unset");
  const ready = started && !saved.refusal && saved.unreadable.length === 0
    && saved.fields.every((field) => field.optional || field.source !== "unset");
  const initialStep = ready ? steps.length - 1 : started ? settingsStep : 0;
  const key = JSON.stringify([access.workspaceId, access.memberId, provider, origin, hostInstall, initialStep]);
  return <SetupGuide key={key} initialStep={initialStep} steps={steps} provider={provider} access={access} />;
}
