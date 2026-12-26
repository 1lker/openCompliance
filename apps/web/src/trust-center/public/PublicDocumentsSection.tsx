import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { formatBytes } from "../../shared/fileSize";
import { DateText } from "../../ui/DateText";
import { FileText, Files, Lock } from "lucide-react";
import { EmptyState, InlineFact, InlineFacts, ItemLines, PublicDocumentRow, PublicDownload, PublicRows, PublicSection } from "../../ui/layout";
import { PUBLIC_SECTIONS } from "./sections";
import { WrittenText } from "../../ui/WrittenText";
import type { PublicTrustCenterDocument } from "./types";
import { usePublicDownload } from "./usePublicDownload";

/**
 * Public list of currently published documents. A public document downloads directly; one shared
 * on request shows its title and summary and opens the request form instead. Asking for all of them at once is the
 * page's main action, in its introduction.
 */
export function PublicDocumentsSection({
  documents,
  onRequestAccess,
}: {
  documents: readonly PublicTrustCenterDocument[];
  onRequestAccess: (documentIds: readonly string[]) => void;
}) {
  const { t } = useTranslation("trust-center");
  const download = usePublicDownload();
  return (
    <PublicSection
      id={PUBLIC_SECTIONS.documents}
      title={t("documents.title")}
      icon={<Files size={18} />}
    >
      {documents.length === 0 ? (
        <EmptyState placement="region" variant="first-use">{t("visitor.empty")}</EmptyState>
      ) : (
          <PublicRows aria-label={t("documents.title")}>
          {documents.map((doc) => (
            <PublicDocumentRow
              key={doc.id}
              icon={doc.access === "on_request" ? <Lock size={18} /> : <FileText size={18} />}
              action={doc.downloadPath ? (
                <PublicDownload
                  href={doc.downloadPath}
                  fileName={doc.fileName}
                  onFetch={(href) => download(href, doc.title)}
                  label={t("download")}
                  aria-label={t("downloadTitle", { title: doc.title })}
                />
              ) : (
                <Button
                  label={t("visitor.ask")}
                  variant="secondary"
                  aria-label={t("visitor.requestDocument", { title: doc.title })}
                  onClick={() => onRequestAccess([doc.id])}
                />
              )}
              facts={(
                <InlineFacts>
                  {doc.access === "on_request" && <InlineFact>{t("visitor.shared")}</InlineFact>}
                  <InlineFact><bdi>{doc.fileName}</bdi></InlineFact>
                  <InlineFact>{formatBytes(doc.sizeBytes)}</InlineFact>
                  <InlineFact>{t("document.column.published")} <DateText value={doc.publishedAt} /></InlineFact>
                </InlineFacts>
              )}
            >
              <ItemLines
                lead={<Text weight="semibold">{doc.title}</Text>}
                body={doc.summary ? <WrittenText color="secondary">{doc.summary}</WrittenText> : undefined}
              />
            </PublicDocumentRow>
          ))}
          </PublicRows>
      )}
    </PublicSection>
  );
}
