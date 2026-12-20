import { BackLink } from "../ui/layout/BackLink";
import { useTranslation } from "react-i18next";
import { connectorCount, connectorText } from "./connectorText";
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
import { hasSetupSteps } from "./ConnectorSetupSteps";
import { providerDisplay } from "./providerDisplay";
import {
  HOST_SECRETS_DIRECTORY, HOST_SETTINGS_FILE, connectorComposeLines, connectorCredentialOverlays, connectorRedirectPath,
  connectorSettingLines, hasSecretFile, redirectRefused, serverSetupQueryOptions,
} from "./serverSetup";
import { testSetupConnection } from "./testSetupConnection";
import type { ConnectorProvider } from "./transport";

/** How a connector's credentials are made, where the page itself offers the first step. */
const CREDENTIAL_STEPS: Partial<Record<ConnectorProvider, string>> = {
  get github() { return connectorText("connectors.chooseCreateGitHubAppAboveSaveThe"); },
};

type Instruction = { label: string; code?: string };

function SetupGuide({ access, provider, initialStep, steps }: {
  access: WorkspaceAccess;
  provider: ConnectorProvider;
  initialStep: number;
  steps: Instruction[];
}) {
  const { t } = useTranslation("evidence-connectors");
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
    <Region title={t("connectors.howToTurnItOn")}>
      <Rows listStyle="decimal" aria-label={t("connectors.stepsFor", { name: label })}>
        {steps.map(({ label: instruction, code }, index) => (
          <ListItem key={instruction} align="start"
            label={(
              <Heading level={3} ref={(element) => { headings.current[index] = element; }} tabIndex={-1}
                aria-current={current === index ? "step" : undefined}>
                {current === index && t("connectors.stepProgress", { current: connectorCount(index + 1), total: connectorCount(steps.length) })}{instruction}
              </Heading>
            )}
            description={(
              <TightStack>
                {code && <CodeBlock code={code} isWrapped />}
                {current === index && (
                  <Actions>
                    {current > 0 && (
                      <BackLink label={t("connectors.back")} variant="secondary" isDisabled={test.isPending} onClick={() => move(index - 1)} />
                    )}
                    {current < last ? (
                      <Button label={t("connectors.continue")} variant="secondary" onClick={() => move(index + 1)} />
                    ) : (
                      <Button label={t("connectors.testConnection")} variant="secondary" isLoading={test.isPending} onClick={() => test.mutate()} />
                    )}
                  </Actions>
                )}
              </TightStack>
            )}
          />
        ))}
      </Rows>
      {test.isError && (
        <Banner status="error" role="alert" title={t("connectors.couldNotVerify", { name: label })}
          description={t("connectors.checkTheServerSettingsAndReadPermissions")} />
      )}
      {test.data && (
        <TightStack>
          <InlineRow role="status">
            {test.data.state && <ConnectorHealthText state={test.data.state} />}
            <Text>{test.data.detail ?? (test.data.state === "verified" ? t("connectors.connectionVerified")
              : test.data.state === "not_configured" ? t("connectors.checkTheSettingsAndRestartTheServer")
                : t("connectors.reviewTheCredentialsAndReadPermissionsOn"))}</Text>
          </InlineRow>
          {(test.data.state === null || test.data.state === "verified") && (
            <Actions><GuardedReloadButton label={t("connectors.reloadConnection", { name: label })} /></Actions>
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
  const { t } = useTranslation("evidence-connectors");
  const label = providerDisplay[provider].label;
  const server = useQuery(serverSetupQueryOptions(access));
  const settings = useQuery(connectorSettingsQueryOptions(access, provider));
  if (server.isPending || settings.isPending) return <RegionSkeleton label={t("connectors.loadingServerSetup")} />;
  if (server.isError) {
    return (
      <Region title={t("connectors.howToTurnItOn")}>
        <PageFailure kind="load" title={t("connectors.couldNotLoadServerSetup")} onRetry={() => void server.refetch()} />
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
      ? t("connectors.sendsPeopleBackOnlyToAnHTTPS", { provider: label, tokenProvider: label })
      : (CREDENTIAL_STEPS[provider] ?? (hasSetupSteps(provider)
        ? t("connectors.makeTheCredentialsWithTheStepsAbove", { name: label })
        : t("connectors.createReadOnlyCredentialsAsTheSetup", { name: label }))),
  }];
  if (redirectPath && !refused) {
    steps.push({ label: t("connectors.addThisRedirectAddressToTheApp", { name: label }), code: origin + redirectPath });
  }
  const settingsStep = steps.length;
  if (hostInstall) {
    if (secretFile) {
      steps.push({
        label: t("connectors.copyEachSecretFileToTheServer"),
        code: `sudo install -o 10001 -g 10001 -m 0400 <file> ${HOST_SECRETS_DIRECTORY}`,
      });
    }
    steps.push({
      label: secretFile
        ? t("connectors.addFileSettings", { name: label })
        : t("connectors.addSettings", { name: label }),
      code: HOST_SETTINGS_FILE,
    }, {
      label: choose
        ? t("connectors.nameCredentials", { name: label })
        : t("connectors.nameConnector", { name: label }),
      code: connectorSettingLines(provider, origin),
    }, { label: t("connectors.applyTheChange"), code: "sudo opencompliance update" });
  } else {
    steps.push({
      label: secretFile
        ? t("connectors.addSecretFiles", { name: label })
        : t("connectors.addServerSettings", { name: label }),
    }, {
      label: choose
        ? t("connectors.composeChoice", { name: label })
        : combine
          ? t("connectors.composeMultiple", { name: label })
          : t("connectors.composeSingle"),
      code: connectorComposeLines(provider, origin),
    });
  }
  steps.push({ label: t("connectors.testTheConnectionAfterTheServerRestarts", { name: label }) });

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
