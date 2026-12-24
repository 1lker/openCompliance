import { evidenceText } from "../evidence/messages";
import type { DocumentLimits } from "./transport";

const typeNames: Record<string, string> = {
  get "application/pdf"() { return evidenceText("evidence.pdf"); },
  get "image/png"() { return evidenceText("evidence.png"); },
  get "image/jpeg"() { return evidenceText("evidence.jpeg"); },
  get "text/plain"() { return evidenceText("evidence.plainText"); },
  get "text/csv"() { return evidenceText("evidence.csv"); },
  get "application/vnd.openxmlformats-officedocument.presentationml.presentation"() { return evidenceText("evidence.powerPoint"); },
  get "application/vnd.openxmlformats-officedocument.wordprocessingml.document"() { return evidenceText("evidence.word"); },
  get "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"() { return evidenceText("evidence.excel"); },
  get "video/mp4"() { return evidenceText("evidence.mp4Video"); },
};

export const STORAGE_UNAVAILABLE = "document_storage_unavailable";

/** What each upload refusal means, by the server's reason code. */
export const uploadFailureMessages: Record<string, string> = {
  get [STORAGE_UNAVAILABLE]() { return evidenceText("evidence.documentStorageIsNotSetUpOn"); },
  get document_type_not_allowed() { return evidenceText("evidence.thisFileTypeIsNotAccepted"); },
  get document_too_large() { return evidenceText("evidence.thisFileIsLargerThanTheUpload"); },
  get document_hash_mismatch() { return evidenceText("evidence.theFileChangedWhileUploadingChooseIt"); },
  get document_empty() { return evidenceText("evidence.thisFileIsEmpty"); },
  get document_access_denied() { return evidenceText("evidence.yourRoleCannotUploadDocuments"); },
};

export function allowedTypesText(limits: DocumentLimits): string {
  return limits.contentTypes.map((type) => typeNames[type] ?? type).join(", ");
}
