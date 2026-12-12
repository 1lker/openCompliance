import type { components } from "../../src/generated/schema";
import { person } from "./people";

type Document = components["schemas"]["Document"];
type DocumentVersion = components["schemas"]["DocumentVersion"];
type VersionFields = Pick<
  DocumentVersion,
  "version" | "digest" | "sizeBytes" | "contentType" | "fileName" | "uploadedByMemberId" | "uploadedAt"
> & Partial<DocumentVersion>;

/** A document version as the API sends it: its uploader named, no retention date and not tombstoned. */
export function documentVersion(fields: VersionFields, uploaderName = "Priya Shah"): DocumentVersion {
  return {
    uploadedBy: person(fields.uploadedByMemberId, uploaderName),
    retentionDueAt: null,
    tombstonedAt: null,
    ...fields,
  };
}

/** An internal document as the API sends it, owned and created by the uploader of its newest version. */
export function apiDocument(id: string, title: string, newest: DocumentVersion, versionCount = newest.version): Document {
  return {
    id,
    title,
    classification: "internal",
    ownerMemberId: newest.uploadedByMemberId,
    owner: newest.uploadedBy,
    createdByMemberId: newest.uploadedByMemberId,
    createdBy: newest.uploadedBy,
    createdAt: newest.uploadedAt,
    versionCount,
    currentVersion: newest,
  };
}
