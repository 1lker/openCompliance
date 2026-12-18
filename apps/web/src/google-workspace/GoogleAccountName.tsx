import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { Identifier } from "../ui/Identifier";
import { InlineRow, TightStack } from "../ui/layout";
import { truncateMiddle } from "../ui/truncate";

/**
 * A Google administrator by name and primary email on one line, as the latest account read returned them. The
 * permanent Google user ID stands in when Google returned neither; `showsId` (the review drawer) adds it under them.
 */
export default function GoogleAccountName({
  userId,
  email,
  name,
  supporting,
  showsId = false,
}: {
  userId: string;
  email: string | null;
  name: string | null;
  supporting?: ReactNode;
  showsId?: boolean;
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
      {showsId && primary !== id && (
        <InlineRow>
          <Text as="span" type="supporting" color="secondary">{t("taskSync.userId", { name: "Google" })}</Text>
          <Identifier value={userId} label={t("taskSync.userId", { name: "Google" })} />
        </InlineRow>
      )}
      {supporting}
    </TightStack>
  );
}
