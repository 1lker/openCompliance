import { useQuery } from "@tanstack/react-query";
import { useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { canUploadDocuments } from "../controls/DocumentVersionPicker";
import { listDocuments, uploadDocument } from "../evidence-documents/transport";
import { TITLE_MAX } from "../shared/limits";
import { STALE_TIME } from "../shared/queryTiming";
import { createRequestId } from "../shared/requestId";
import { peopleKeys } from "./queries";

/**
 * The optional file that proves a confirmation. `limits` is what the workspace's document storage accepts: without it,
 * or when the member may not upload, no file is asked for. `store` keeps the file as a confidential evidence document
 * and answers its ID, once per file, so a second try after a refused confirmation does not store it twice.
 */
export function useProofDocument(access: WorkspaceAccess, { isAsking, isAllowed }: { isAsking: boolean; isAllowed: boolean }) {
  const [file, setFile] = useState<File | null>(null);
  const stored = useRef<{ file: File; documentId: string } | null>(null);
  const uploadRequest = useRef<{ file: File; requestId: string } | null>(null);
  const offersProof = isAllowed && canUploadDocuments(access);
  const storage = useQuery({
    queryKey: [...peopleKeys.all(access), "proof-storage"],
    queryFn: ({ signal }) => listDocuments({ search: "", classification: null }, null, signal),
    enabled: isAsking && offersProof,
    staleTime: STALE_TIME.standard,
  });
  const limits = offersProof ? storage.data?.limits ?? null : null;

  return {
    file,
    setFile,
    limits,
    isTooLarge: Boolean(file && limits && file.size > limits.maxBytes),
    reset() {
      setFile(null);
      stored.current = null;
      uploadRequest.current = null;
    },
    async store(title: string, signal: AbortSignal): Promise<string[]> {
      if (!file || !limits) return [];
      if (stored.current?.file !== file) {
        if (uploadRequest.current?.file !== file) uploadRequest.current = { file, requestId: createRequestId("document") };
        const upload = await uploadDocument(access, file,
          { kind: "new", input: { title: title.slice(0, TITLE_MAX), classification: "confidential", ownerMemberId: access.memberId } },
          uploadRequest.current.requestId, signal);
        stored.current = { file, documentId: upload.document.id };
      }
      return [stored.current.documentId];
    },
  };
}
