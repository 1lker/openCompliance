import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { InlineRow, TightStack } from "../ui/layout";
import { truncateMiddle } from "../ui/truncate";

/**
 * A Google administrator by name and primary email on one line, as the latest account read returned them. The
 * permanent Google user ID shows only when Google returned neither; the review drawer names it.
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
  const { t } = useTranslation("evidence-connectors");
  const id = t("providers.common.id2", { v0: truncateMiddle(userId) });
  const primary = name ?? email ?? id;
  const secondary = name !== null ? email : null;
  return (
    <TightStack>
      <InlineRow>
        <Text as="span" weight="semibold"><BreakAtSeparators value={primary} /></Text>
        {secondary && (
          <Text as="span" type="supporting" color="secondary"><BreakAtSeparators value={secondary} /></Text>
        )}
      </InlineRow>
      {supporting}
    </TightStack>
  );
}
