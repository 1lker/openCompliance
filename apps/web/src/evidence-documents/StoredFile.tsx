import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import type { StoredEvidenceFile } from "../controls/manualEvidenceTransport";
import { ThroughApiToken } from "./ThroughApiToken";
import { downloadHref, formatBytes } from "./transport";

/**
 * The stored file evidence carries: its name, version and size. Where the reader may open the
 * document library, the file downloads through it.
 */
export function StoredFile({ file, canDownload }: { file: StoredEvidenceFile; canDownload: boolean }) {
  return (
    <HStack gap={2} vAlign="center" wrap="wrap">
      <Text type="supporting">
        File <bdi>{file.fileName}</bdi> · Version {file.version} · {formatBytes(file.sizeBytes)}
        {file.uploadedThrough && <> · Uploaded<ThroughApiToken name={file.uploadedThrough} /></>}
      </Text>
      {canDownload && (
        <Link href={downloadHref(file.documentId, file.version)} download
          aria-label={`Download ${file.fileName}, version ${file.version}`}>
          Download
        </Link>
      )}
    </HStack>
  );
}
