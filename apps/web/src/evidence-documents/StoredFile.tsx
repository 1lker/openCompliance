import { useTranslation } from "react-i18next";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import type { StoredEvidenceFile } from "../controls/manualEvidenceTransport";
import { InlineRow } from "../ui/layout";
import { ThroughApiToken } from "./ThroughApiToken";
import { downloadHref, formatBytes } from "./transport";

/**
 * The stored file evidence carries: its name, version and size. Where the reader may open the
 * document library, the file downloads through it. The API leaves the digest and size out of a
 * file made from an access review the reader may not open: it then shows no size and no download.
 */
export function StoredFile({ file, canDownload }: { file: StoredEvidenceFile; canDownload: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <InlineRow>
      <Text type="supporting">
        {t("evidence.file")} <bdi>{file.fileName}</bdi> {t("evidence.fileVersion")} {file.version}{file.sizeBytes !== undefined && <> · {formatBytes(file.sizeBytes)}</>}
        {file.uploadedThrough && <> {t("evidence.uploadedLabel")}<ThroughApiToken name={file.uploadedThrough} /></>}
      </Text>
      {canDownload && file.digest !== undefined && (
        <Link href={downloadHref(file.documentId, file.version)} download
          aria-label={t("evidence.downloadVersionLabel", { fileName: file.fileName, version: file.version })}>
          {t("evidence.download")}
        </Link>
      )}
    </InlineRow>
  );
}
