import { useTranslation } from "react-i18next";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { ActionLink } from "../ui/layout/ActionLink";
import { Region, Rows, TightStack } from "../ui/layout";
import { connectorText } from "./connectorText";
import { providerDisplay } from "./providerDisplay";
import type { ConnectorProvider } from "./transport";

/** One step of what a person does in the provider's console before the Connect form, in the order they do it. */
export type SetupStep = {
  /** What to do, in one or two short sentences. */
  text: string;
  /** What to run or copy, shown with a copy button. */
  code?: string;
  /** Where in the provider's console the step happens. */
  link?: { href: string; label: string };
};

const GCP_SCRIPT = "https://raw.githubusercontent.com/1lker/openCompliance/main/deploy/gcp/setup-read-only.sh";

/**
 * The steps each connector's provider asks for before its Connect form can be filled in: what to create, which
 * roles, scopes or APIs it needs, and where each value of the form is copied from. Every fact here is checked against
 * the connector's code and docs/connector-setup.md; a connector without steps keeps only its setup guide links.
 */
const SETUP_STEPS: Partial<Record<ConnectorProvider, () => SetupStep[]>> = {
  google_cloud: () => [
    {
      text: connectorText("setupSteps.googleCloud.openCloudShell"),
      link: { href: "https://shell.cloud.google.com/?show=terminal", label: connectorText("setupSteps.googleCloud.openCloudShellLink") },
    },
    {
      text: connectorText("setupSteps.googleCloud.runScript"),
      code: `curl -fsSLO ${GCP_SCRIPT}\nbash setup-read-only.sh --projects PROJECT_ID --key-file key.json\ncat key.json`,
    },
    { text: connectorText("setupSteps.googleCloud.organization") },
    { text: connectorText("setupSteps.googleCloud.connect") },
  ],
};

/** Whether a connector has its own setup steps on its page. */
export function hasSetupSteps(provider: ConnectorProvider): boolean {
  return SETUP_STEPS[provider] !== undefined;
}

/**
 * What a person does in the provider's console before choosing Connect (DESIGN.md pattern 18, the not-connected
 * state of a connection page): a short numbered list with the commands to copy, above the Connect action.
 */
export function ConnectorSetupSteps({ provider }: { provider: ConnectorProvider }) {
  const { t } = useTranslation("evidence-connectors");
  const steps = SETUP_STEPS[provider]?.();
  if (!steps) return null;
  return (
    <Region title={t("setupSteps.title")}>
      <Rows listStyle="decimal" aria-label={t("connectors.stepsFor", { name: providerDisplay[provider].label })}>
        {steps.map((step) => (
          <ListItem
            key={step.text}
            align="start"
            label={<Text>{step.text}</Text>}
            description={(step.code || step.link) ? (
              <TightStack>
                {step.code && <CodeBlock code={step.code} isWrapped />}
                {step.link && <ActionLink href={step.link.href} label={step.link.label} isExternal isFlush />}
              </TightStack>
            ) : undefined}
          />
        ))}
      </Rows>
    </Region>
  );
}
