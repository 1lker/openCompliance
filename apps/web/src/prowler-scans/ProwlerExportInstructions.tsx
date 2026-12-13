import { Text } from "@astryxdesign/core/Text";
import { EVIDENCE_OBJECT_MAX_BYTES } from "../shared/limits";
import { Identifier } from "../ui/Identifier";
import { ContentStack, TightStack } from "../ui/layout";
import { formatByteSize, type ProwlerImportSettings } from "./prowlerRegisterTransport";
import { formatProwlerExportCommand, PROWLER_COMPACT_COMMAND } from "./prowlerShared";

const MAX_IMPORT_SIZE_LABEL = formatByteSize(EVIDENCE_OBJECT_MAX_BYTES);

/**
 * Shared read-only instructions for exporting a Prowler AWS JSON-OCSF report and compacting it when
 * needed. Shown upfront on Prowler scans before setup and inside the Import Prowler scan drawer.
 */
export function ProwlerExportInstructions({
  settings,
}: {
  settings?: ProwlerImportSettings | null;
}) {
  const exportCommand = formatProwlerExportCommand(settings);
  return (
    <ContentStack>
      <TightStack>
        <Text color="secondary">
          Run Prowler with your own read-only AWS credentials (SecurityAudit, ViewOnlyAccess, and optional
          prowler-additions-policy.json). Scope with checks, services, or regions to stay within {MAX_IMPORT_SIZE_LABEL}.
        </Text>
        <Identifier
          value={exportCommand}
          label="Prowler export command"
          isWhole
        />
      </TightStack>
      <TightStack>
        <Text color="secondary">
          If an export exceeds {MAX_IMPORT_SIZE_LABEL}, compact whitespace before uploading:
        </Text>
        <Identifier
          value={PROWLER_COMPACT_COMMAND}
          label="jq compact command"
          isWhole
        />
      </TightStack>
    </ContentStack>
  );
}
