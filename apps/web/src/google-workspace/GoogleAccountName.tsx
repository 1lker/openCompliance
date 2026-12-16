import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { TightStack } from "../ui/layout";
import { truncateMiddle } from "../ui/truncate";

/**
 * A Google administrator by name and primary email, as the latest account read returned them, with
 * the permanent Google user ID as plain secondary text.
 */
export default function GoogleAccountName({
  userId,
  email,
  name,
  supporting,
}: {
  userId: string;
  email: string | null;
  name: string | null;
  supporting?: ReactNode;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const id = tProvider("providers.common.id2", { v0: truncateMiddle(userId) });
  const primary = name ?? email ?? id;
  const secondary = [name !== null ? email : null, primary === id ? null : id].filter(
    (line): line is string => line !== null,
  );
  return (
    <TightStack>
      <Text as="span" weight="semibold"><BreakAtSeparators value={primary} /></Text>
      {secondary.map((line) => (
        <Text key={line} as="span" type="supporting" color="secondary">
          <BreakAtSeparators value={line} />
        </Text>
      ))}
      {supporting}
    </TightStack>
  );
}
