import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { formatBytes } from "../../evidence-documents/transport";
import { DateText } from "../../ui/DateText";
import { DividerRows, InlineFact, InlineFacts, ItemLines } from "../../ui/layout";
import { Region } from "../../ui/Region";
import { RowWithAction } from "../../ui/RowWithAction";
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
        <DividerRows as="ul" aria-label={t("documents.title")}>
          {documents.map((doc) => (
            <RowWithAction
              key={doc.id}
              summary={(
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
              )}
              action={doc.downloadPath ? (
                <Link href={doc.downloadPath} download={doc.fileName} aria-label={t("downloadTitle", { title: doc.title })}>
                  {t("download")}
                </Link>
              ) : (
                <Button
                  label={t("visitor.ask")}
                  variant="ghost"
                  aria-label={t("visitor.requestDocument", { title: doc.title })}
                  onClick={() => onRequestAccess([doc.id])}
                />
              )}
            />
          ))}
        </DividerRows>
      )}
    </Region>
  );
}
