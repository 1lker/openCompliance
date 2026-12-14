import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { authenticationQueryOptions } from "../data/authenticationQuery";
import { Region, Rows } from "../ui/layout";
import { providerDisplay } from "./providerDisplay";
import { connectorComposeFiles, connectorRedirectPath } from "./serverSetup";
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

/**
 * The steps that turn a connector on, for an operator of a private workspace whose server does not have it yet:
 * shared sign-in when the server lacks it, the provider's read-only credentials, the redirect address this server
 * answers on where the provider asks for one, the settings, and the Compose files to add to the ones the server already
 * starts with (never a whole command, which would drop the files it uses today), then finishing the connection on this
 * page. The setting names stay in the setup guide; this page names only what a person copies.
 */
export function ConnectorTurnOnSteps({ provider, access }: { provider: ConnectorProvider; access: WorkspaceAccess }) {
  const label = providerDisplay[provider].label;
  const authentication = useQuery(authenticationQueryOptions(access));
  const composeFiles = connectorComposeFiles(provider).map((file) => `-f ${file}`).join(" ");
  const redirectPath = connectorRedirectPath(provider);
  const origin = typeof window === "undefined" ? "" : window.location.origin;

  return (
    <Region title={TURN_ON_TITLE}>
      <Rows listStyle="decimal" aria-label={`Steps to turn on ${label}`}>
        {authentication.data === false && (
          <Step label="Set up single sign-on (OpenID Connect) for this server. Every connector needs it." />
        )}
        <Step label={CREDENTIAL_STEPS[provider] ?? `Create read-only ${label} credentials, as the setup guide describes.`} />
        {redirectPath !== null && (
          <Step
            label={`Add this redirect address to the ${label} app:`}
            detail={<CodeBlock code={`${origin}${redirectPath}`} isWrapped />}
          />
        )}
        <Step label={`Add the ${label} settings the setup guide lists to the server's settings, and keep each secret in a file outside the checkout.`} />
        <Step
          label="Add these Compose files to the ones the server already starts with, then restart it:"
          detail={<CodeBlock code={composeFiles} isWrapped />}
        />
        <Step label="Reload this page, then finish connecting here." />
      </Rows>
    </Region>
  );
}
