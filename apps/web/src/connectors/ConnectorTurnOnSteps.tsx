import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { authenticationQueryOptions } from "../data/authenticationQuery";
import { Region, Rows } from "../ui/layout";
import { providerDisplay } from "./providerDisplay";
import {
  HOST_SECRETS_DIRECTORY, HOST_SETTINGS_FILE, connectorComposeLines, connectorCredentialOverlays, connectorRedirectPath,
  connectorSettingLines, hasSecretFile, redirectRefused, serverSetupQueryOptions,
} from "./serverSetup";
import type { ConnectorProvider } from "./transport";

/** The heading of the steps a server administrator follows to turn a connector on. */
export const TURN_ON_TITLE = "How to turn it on";

/** How a connector's credentials are made, where the page itself offers the first step. */
const CREDENTIAL_STEPS: Partial<Record<ConnectorProvider, string>> = {
  github: "Choose Create GitHub App above, save the private key GitHub shows once, and install the App on the repositories in scope.",
};

function Step({ label, detail }: { label: string; detail?: ReactNode }) {
  return <ListItem align="start" label={<Text>{label}</Text>} description={detail} />;
}

function Code({ code }: { code: string }) {
  return <CodeBlock code={code} isWrapped />;
}

/**
 * The steps that turn a connector on, for an operator of a private workspace whose server does not have it yet:
 * shared sign-in when the server lacks it, the provider's read-only credentials, the redirect address the server
 * builds from its own origin where the provider asks for one, then what the server needs. A server set up by the
 * one-step cloud install gets the secret file's place, the `OC_CONNECTORS` line and `sudo opencompliance update`; a
 * server run from hand-written Compose files gets the Compose files to add to the ones it already starts with (never a
 * whole command, which would drop the files it uses today). A connector with several kinds of credentials lists one
 * line per kind, each with what it is for. The list waits for both answers, so it never renumbers, and keeps the
 * sign-in step when the server could not say whether it signs people in with it. The setting names stay in the setup
 * guide; this page names only what a person copies.
 */
export function ConnectorTurnOnSteps({ provider, access }: { provider: ConnectorProvider; access: WorkspaceAccess }) {
  const label = providerDisplay[provider].label;
  const authentication = useQuery(authenticationQueryOptions(access));
  const server = useQuery(serverSetupQueryOptions(access));
  if (authentication.isPending || server.isPending) return null;

  const origin = server.data?.origin ?? (typeof window === "undefined" ? "" : window.location.origin);
  const hostInstall = server.data?.hostInstall === true;
  const redirectPath = connectorRedirectPath(provider);
  const refused = redirectRefused(provider, origin);
  const { pick, overlays } = connectorCredentialOverlays(provider, origin);
  const choose = overlays.length > 1 && pick === "one";
  const combine = overlays.length > 1 && pick === "any";
  const secretFile = hasSecretFile(provider);

  return (
    <Region title={TURN_ON_TITLE}>
      <Rows listStyle="decimal" aria-label={`Steps to turn on ${label}`}>
        {authentication.data !== true && (
          <Step label="Set up single sign-on (OpenID Connect) for this server. Every connector needs it." />
        )}
        <Step
          label={refused
            ? `${label} sends people back only to an HTTPS address, and this server answers on HTTP. Create a ${label} token instead, as the setup guide describes.`
            : (CREDENTIAL_STEPS[provider] ?? `Create read-only ${label} credentials, as the setup guide describes.`)}
        />
        {redirectPath !== null && !refused && (
          <Step label={`Add this redirect address to the ${label} app:`} detail={<Code code={`${origin}${redirectPath}`} />} />
        )}
        {hostInstall ? (
          <>
            {secretFile && (
              <Step
                label="Copy each secret file to the server, readable only by Open Compliance:"
                detail={<Code code={`sudo install -o 10001 -g 10001 -m 0400 <file> ${HOST_SECRETS_DIRECTORY}`} />}
              />
            )}
            <Step
              label={secretFile
                ? `Add the ${label} settings the setup guide lists to the server's settings file, each file setting pointing at the copied file:`
                : `Add the ${label} settings the setup guide lists to the server's settings file:`}
              detail={<Code code={HOST_SETTINGS_FILE} />}
            />
            <Step
              label={choose
                ? `In the same file, name ${label} with the line for the credentials you made. Add it to an existing OC_CONNECTORS line, separated by a space:`
                : `In the same file, name ${label}. Add it to an existing OC_CONNECTORS line, separated by a space:`}
              detail={<Code code={connectorSettingLines(provider, origin)} />}
            />
            <Step label="Apply the change:" detail={<Code code="sudo opencompliance update" />} />
          </>
        ) : (
          <>
            <Step
              label={secretFile
                ? `Add the ${label} settings the setup guide lists to the server's settings, and keep each secret in a file outside the checkout.`
                : `Add the ${label} settings the setup guide lists to the server's settings.`}
            />
            <Step
              label={choose
                ? `Add these Compose files to the ones the server already starts with, keeping only the ${label} line for the credentials you made, then restart it:`
                : combine
                  ? `Add these Compose files to the ones the server already starts with, leaving out the ${label} lines you do not use, then restart it:`
                  : "Add these Compose files to the ones the server already starts with, then restart it:"}
              detail={<Code code={connectorComposeLines(provider, origin)} />}
            />
          </>
        )}
        <Step label="Reload this page, then finish connecting here." />
      </Rows>
    </Region>
  );
}
