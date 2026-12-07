import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Grid } from "@astryxdesign/core/Grid";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId, type ReactNode } from "react";

export type SettingsGroupProps = {
  title: string;
  headingId?: string;
  description?: ReactNode;
  meta?: ReactNode;
  actions?: ReactNode;
  /** When true, wraps children in `FormLayout` so form fields own their spacing ([spacing]). */
  asForm?: boolean;
  children?: ReactNode;
};

/**
 * Settings section: explanation beside fields (LAYOUT-SPEC §1, §2 and §3, [T:settings:142-151]).
 * Uses `Grid columns={{ minWidth: 320, max: 3 }} gap={10}` with an explanation `VStack gap={1}`
 * (`Heading level={2}` + `<Text color="secondary">`) and fields on the right.
 */
export function SettingsGroup({
  title,
  headingId,
  description,
  meta,
  actions,
  asForm = false,
  children,
}: SettingsGroupProps) {
  const generatedId = useId();
  const id = headingId ?? generatedId;

  return (
    <section aria-labelledby={id}>
      <Grid columns={{ minWidth: 320, max: 3 }} gap={10}>
        <VStack gap={1}>
          <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
            <Heading level={2} id={id}>{title}</Heading>
            {meta && <Text type="supporting" color="secondary" hasTabularNumbers>{meta}</Text>}
          </HStack>
          {description && (
            typeof description === "string"
              ? <Text color="secondary">{description}</Text>
              : <Text as="div" color="secondary">{description}</Text>
          )}
          {actions && <HStack gap={2} wrap="wrap">{actions}</HStack>}
        </VStack>
        {asForm ? (
          <FormLayout>{children}</FormLayout>
        ) : (
          <VStack gap={4}>{children}</VStack>
        )}
      </Grid>
    </section>
  );
}
