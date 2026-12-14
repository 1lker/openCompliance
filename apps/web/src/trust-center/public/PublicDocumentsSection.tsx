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
  const onRequest = documents.filter((doc) => doc.access === "on_request");
  return (
    <Region
      title="Published documents"
      level={2}
      actions={onRequest.length > 0 ? (
        <Button
          label="Request access"
          variant="secondary"
          onClick={() => onRequestAccess(onRequest.map((doc) => doc.id))}
        />
      ) : undefined}
    >
      {documents.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title="Nothing published yet"
          description="Security documents shared by this organization will appear here."
        />
      ) : (
        <DividerRows as="ul" aria-label="Published documents">
          {documents.map((doc) => (
            <RowWithAction
              key={doc.id}
              summary={(
                <ItemLines
                  lead={<Text weight="semibold">{doc.title}</Text>}
                  supporting={(
                    <InlineFacts>
                      {doc.access === "on_request" && <InlineFact>Shared on request</InlineFact>}
                      <InlineFact><bdi>{doc.fileName}</bdi></InlineFact>
                      <InlineFact>{formatBytes(doc.sizeBytes)}</InlineFact>
                      <InlineFact>Published <DateText value={doc.publishedAt} /></InlineFact>
                    </InlineFacts>
                  )}
                  body={doc.summary ? <WrittenText color="secondary">{doc.summary}</WrittenText> : undefined}
                />
              )}
              action={doc.downloadPath ? (
                <Link href={doc.downloadPath} download={doc.fileName} aria-label={`Download ${doc.title}`}>
                  Download
                </Link>
              ) : (
                <Button
                  label="Request"
                  variant="ghost"
                  aria-label={`Request access to ${doc.title}`}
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
