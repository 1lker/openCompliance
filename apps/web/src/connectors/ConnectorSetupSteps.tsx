import { useTranslation } from "react-i18next";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { setupGuide } from "../connector-coverage/display";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { GuideLinks } from "../ui/GuideLinks";
import { ActionLink } from "../ui/layout/ActionLink";
import { PageSlot, Region, Rows, TightStack } from "../ui/layout";
import { providerDisplay } from "./providerDisplay";
import { SETUP_STEPS } from "./setup-steps";
import type { ConnectorProvider } from "./transport";

/** Whether a connector has its own setup steps on its page. */
export function hasSetupSteps(provider: ConnectorProvider): boolean {
  return SETUP_STEPS[provider] !== undefined;
}

/**
 * What a person does in the provider's console before choosing Connect (DESIGN.md pattern 18, the not-connected
 * state of a connection page): a short numbered list with the commands to copy, with the actions kept in reach.
 */
export function ConnectorSetupSteps({ provider, consequence }: { provider: ConnectorProvider; consequence: string }) {
  const { t } = useTranslation("evidence-connectors");
  const name = providerDisplay[provider].label;
  const steps = SETUP_STEPS[provider]?.() ?? [];
  const guide = setupGuide(provider);
  // Prefer a step's deep link, including sections with a provider-specific label.
  const guidePage = guide.site.split("#")[0];
  const hasGuide = steps.some(({ link }) => link && "guide" in link && link.guide.site.split("#")[0] === guidePage);
  return (
    <Region
      title={t("setupSteps.title")}
      description={t("connectors.adminConnect")}
    >
      <PageSlot name="status"><ConnectorHealthText state="not_configured" /></PageSlot>
      <Text>{t("setupSteps.intro", { name })}</Text>
      <Text>{consequence}</Text>
      {!hasGuide && <GuideLinks tone="accent" guide={guide} label={t("setupSteps.openSetupGuide")} isFlush />}
      {steps.length > 0 && (
        <Rows kind="instructions" listStyle="decimal" aria-label={t("connectors.stepsFor", { name })}>
          {steps.map((step) => (
            <ListItem
              key={step.text}
              align="start"
              label={(
                <TightStack>
                  {step.title && <Text type="label">{step.title}</Text>}
                  <Text>{step.text}</Text>
                </TightStack>
              )}
              description={(step.code || step.link) ? (
                <TightStack>
                  {step.code && <CodeBlock code={step.code} title={step.codeTitle} isWrapped />}
                  {step.link && ("guide" in step.link
                    ? <GuideLinks tone="accent" guide={step.link.guide} label={step.link.label} isFlush />
                    : <ActionLink tone="accent" href={step.link.href} label={step.link.label} isExternal isFlush />)}
                </TightStack>
              ) : undefined}
            />
          ))}
        </Rows>
      )}
    </Region>
  );
}
