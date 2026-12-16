import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { EVIDENCE_OBJECT_MAX_BYTES } from "../shared/limits";
import { Identifier } from "../ui/Identifier";
import { ContentStack, TightStack } from "../ui/layout";
import { formatByteSize, type ProwlerImportSettings } from "./prowlerRegisterTransport";
import { formatProwlerExportCommand, PROWLER_COMPACT_COMMAND } from "./prowlerShared";

/**
 * Shared read-only instructions for exporting a Prowler AWS JSON-OCSF report and compacting it when
 * needed. Shown upfront on Prowler scans before setup and inside the Import Prowler scan drawer.
 */
export function ProwlerExportInstructions({
  settings,
}: {
  settings?: ProwlerImportSettings | null;
}) {
  const { t } = useTranslation("security-operations");
  const limit = formatByteSize(EVIDENCE_OBJECT_MAX_BYTES);
  const exportCommand = formatProwlerExportCommand(settings);
  return (
    <ContentStack>
      <TightStack>
        <Text color="secondary">
          {t("prowler.export.run", { limit })}
        </Text>
        <Identifier
          value={exportCommand}
          label={t("prowler.export.command")}
          isWhole
        />
      </TightStack>
      <TightStack>
        <Text color="secondary">
          {t("prowler.export.compact", { limit })}
        </Text>
        <Identifier
          value={PROWLER_COMPACT_COMMAND}
          label={t("prowler.export.compactCommand")}
          isWhole
        />
      </TightStack>
    </ContentStack>
  );
}
