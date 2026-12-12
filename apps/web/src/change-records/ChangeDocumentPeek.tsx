import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { DocumentPeek } from "../evidence-documents/DocumentPeek";
import { loadDocument } from "../evidence-documents/transport";
import type { DetailState } from "../evidence-documents/useEvidenceDocuments";
import { isProgramRecordId } from "../program-scope/transport";
import { ApiError } from "../shared/apiError";

type DetailEntry = { id: string | null; state: DetailState };

/**
 * In-place peek for an evidence document linked to a change record (DESIGN.md 1.2).
 * Loads document metadata, versions, digests, and download links without leaving the change record.
 */
export function ChangeDocumentPeek({
  access,
  documentId,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  documentId: string | null;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [detailEntry, setDetailEntry] = useState<DetailEntry>({ id: null, state: { kind: "none" } });
  const [revision, setRevision] = useState(0);
  const [reloading, setReloading] = useState(false);
  const [loadingMoreVersions, setLoadingMoreVersions] = useState(false);
  const moreVersionsController = useRef<AbortController | null>(null);
  const accessRef = useRef(onAccessChange);
  accessRef.current = onAccessChange;

  const validId = documentId !== null && isProgramRecordId(documentId) ? documentId : null;

  useEffect(() => {
    moreVersionsController.current?.abort();
    moreVersionsController.current = null;
    setLoadingMoreVersions(false);

    if (documentId === null) {
      setReloading(false);
      setDetailEntry({ id: null, state: { kind: "none" } });
      return;
    }
    if (validId === null) {
      setReloading(false);
      setDetailEntry({ id: null, state: { kind: "missing" } });
      return;
    }

    const controller = new AbortController();
    let active = true;
    setReloading(true);
    setDetailEntry((current) =>
      current.id === validId && current.state.kind === "ready"
        ? current
        : { id: validId, state: { kind: "loading" } },
    );

    loadDocument(validId, null, controller.signal).then(
      (value) => {
        setDetailEntry({
          id: validId,
          state: { kind: "ready", value, loadedAt: new Date().toISOString(), stale: false },
        });
      },
      (error: unknown) => {
        if (controller.signal.aborted) return;
        if (error instanceof ApiError && error.status === 401) {
          accessRef.current(error);
          return;
        }
        if (error instanceof ApiError && error.status === 403) {
          setDetailEntry({ id: validId, state: { kind: "denied" } });
          return;
        }
        if (error instanceof ApiError && (error.status === 404 || error.status === 400)) {
          setDetailEntry({ id: validId, state: { kind: "missing" } });
          return;
        }
        setDetailEntry((current) =>
          current.id === validId && current.state.kind === "ready"
            ? { id: validId, state: { ...current.state, stale: true, staleAction: "reload" } }
            : { id: validId, state: { kind: "error" } },
        );
      },
    ).finally(() => {
      if (active) setReloading(false);
    });

    return () => {
      active = false;
      controller.abort();
      moreVersionsController.current?.abort();
      moreVersionsController.current = null;
    };
  }, [documentId, validId, revision]);

  const detail: DetailState = documentId === null
    ? { kind: "none" }
    : validId === null
      ? { kind: "missing" }
      : detailEntry.id === validId
        ? detailEntry.state
        : { kind: "loading" };

  const loadMoreVersions = useCallback(async () => {
    if (moreVersionsController.current !== null || detail.kind !== "ready" || detail.value.nextBefore === null) return;
    const { nextBefore } = detail.value;
    const id = detail.value.document.id;
    const controller = new AbortController();
    moreVersionsController.current = controller;
    setLoadingMoreVersions(true);
    try {
      const next = await loadDocument(id, nextBefore, controller.signal);
      if (controller.signal.aborted) return;
      setDetailEntry((current) =>
        current.id === id
        && current.state.kind === "ready"
        && current.state.value.document.id === id
        && current.state.value.nextBefore === nextBefore
          ? {
            id,
            state: {
              ...current.state,
              value: {
                ...current.state.value,
                versions: [...current.state.value.versions, ...next.versions],
                nextBefore: next.nextBefore,
              },
              loadedAt: current.state.staleAction === "reload" ? current.state.loadedAt : new Date().toISOString(),
              stale: current.state.staleAction === "reload" ? current.state.stale : false,
              staleAction: current.state.staleAction === "reload" ? "reload" : undefined,
            },
          }
          : current,
      );
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error instanceof ApiError && error.status === 401) {
        accessRef.current(error);
      } else if (error instanceof ApiError && error.status === 403) {
        setDetailEntry({ id, state: { kind: "denied" } });
      } else {
        setDetailEntry((current) =>
          current.id === id && current.state.kind === "ready"
            ? { id, state: { ...current.state, stale: true, staleAction: "more" } }
            : current,
        );
      }
    } finally {
      if (moreVersionsController.current === controller) {
        moreVersionsController.current = null;
        setLoadingMoreVersions(false);
      }
    }
  }, [detail]);

  const handleRetry = useCallback(() => {
    if (detail.kind === "ready" && detail.staleAction === "more" && detail.value.nextBefore !== null) {
      void loadMoreVersions();
      return;
    }
    setRevision((value) => value + 1);
  }, [detail, loadMoreVersions]);

  const limits = detail.kind === "ready" ? detail.value.limits : null;

  return (
    <DocumentPeek
      access={access}
      limits={limits}
      detail={detail}
      isOpen={documentId !== null}
      focusKey={documentId}
      isStorageSetUp={limits !== null}
      isRetrying={reloading || loadingMoreVersions}
      isLoadingMoreVersions={loadingMoreVersions}
      updateDocumentTitle={false}
      onClose={onClose}
      onRetry={handleRetry}
      onLoadMoreVersions={() => void loadMoreVersions()}
      onAccessChange={onAccessChange}
    />
  );
}
