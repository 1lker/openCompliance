import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { formatBytes } from "../../evidence-documents/transport";
import { DateText } from "../../ui/DateText";
import { FileText, Lock } from "lucide-react";
import { InlineFact, InlineFacts, ItemLines, PublicDocumentRow, PublicPanel, PublicRows } from "../../ui/layout";
import { Region } from "../../ui/Region";
import { PUBLIC_SECTIONS } from "./sections";
import { WrittenText } from "../../ui/WrittenText";
import type { PublicTrustCenterDocument } from "./types";

/**
 * Public list of currently published documents. A public document downloads directly; one shared
 * on request shows its title and summary and opens the request form instead.
 */
export function PublicDocumentsSection({
  documents,
  onRequestAccess,
}: {
  documents: readonly PublicTrustCenterDocument[];
  onRequestAccess: (documentIds: readonly string[]) => void;
}) {
  const { t } = useTranslation("trust-center");
  const onRequest = documents.filter((doc) => doc.access === "on_request");
  return (
    <Region
      title={t("documents.title")}
      headingId={PUBLIC_SECTIONS.documents}
      level={2}
      actions={onRequest.length > 0 ? (
        <Button
          label={t("visitor.request")}
          variant="primary"
          onClick={() => onRequestAccess(onRequest.map((doc) => doc.id))}
        />
      ) : undefined}
    >
      {documents.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title={t("visitor.empty")}
          description={t("visitor.hint")}
        />
      ) : (
        <PublicPanel>
          <PublicRows aria-label={t("documents.title")}>
          {documents.map((doc) => (
            <PublicDocumentRow
              key={doc.id}
              icon={doc.access === "on_request" ? <Lock size={18} /> : <FileText size={18} />}
              action={doc.downloadPath ? (
                <Link href={doc.downloadPath} download={doc.fileName} aria-label={t("downloadTitle", { title: doc.title })}>
                  {t("download")}
                </Link>
              ) : (
                <Button
                  label={t("visitor.ask")}
                  variant="secondary"
                  aria-label={t("visitor.requestDocument", { title: doc.title })}
                  onClick={() => onRequestAccess([doc.id])}
                />
              )}
            >
                <ItemLines
                  lead={<Text weight="semibold">{doc.title}</Text>}
                  supporting={(
                    <InlineFacts>
                      {doc.access === "on_request" && <InlineFact>{t("visitor.shared")}</InlineFact>}
                      <InlineFact><bdi>{doc.fileName}</bdi></InlineFact>
                      <InlineFact>{formatBytes(doc.sizeBytes)}</InlineFact>
                      <InlineFact>{t("filter.published")} <DateText value={doc.publishedAt} /></InlineFact>
                    </InlineFacts>
                  )}
                  body={doc.summary ? <WrittenText color="secondary">{doc.summary}</WrittenText> : undefined}
                />
            </PublicDocumentRow>
          ))}
          </PublicRows>
        </PublicPanel>
      )}
    </Region>
  );
}
