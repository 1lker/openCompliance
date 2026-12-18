import { useTranslation } from "react-i18next";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { ActionLink } from "../ui/layout/ActionLink";
import { FormSection } from "../ui/forms/FormSection";
import { Region, Rows, TightStack } from "../ui/layout";
import { providerDisplay } from "./providerDisplay";
import { SETUP_STEPS } from "./setup-steps";
import type { ConnectorProvider } from "./transport";

/** Whether a connector has its own setup steps on its page. */
export function hasSetupSteps(provider: ConnectorProvider): boolean {
  return SETUP_STEPS[provider] !== undefined;
}

/**
 * What a person does in the provider's console before choosing Connect (DESIGN.md pattern 18, the not-connected
 * state of a connection page): a short numbered list with the commands to copy, above the Connect action.
 */
export function ConnectorSetupSteps({ provider, inDrawer = false }: {
  provider: ConnectorProvider;
  /** In the Connect drawer the steps are one of its section cards, above the credentials. */
  inDrawer?: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const steps = SETUP_STEPS[provider]?.();
  if (!steps) return null;
  const list = (
    <Rows listStyle="decimal" aria-label={t("connectors.stepsFor", { name: providerDisplay[provider].label })}>
      {steps.map((step) => (
        <ListItem
          key={step.text}
          align="start"
          label={<Text>{step.text}</Text>}
          description={(step.code || step.link) ? (
            <TightStack>
              {step.code && <CodeBlock code={step.code} />}
              {step.link && <ActionLink href={step.link.href} label={step.link.label} isExternal isFlush />}
            </TightStack>
          ) : undefined}
        />
      ))}
    </Rows>
  );
  return inDrawer
    ? <FormSection title={t("setupSteps.title")}>{list}</FormSection>
    : <Region title={t("setupSteps.title")}>{list}</Region>;
}
