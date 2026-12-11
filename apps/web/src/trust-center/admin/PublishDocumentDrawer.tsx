import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useInfiniteQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../../api";
import { classificationLabels, listDocuments, loadDocument, type EvidenceDocument } from "../../evidence-documents/transport";
import { workspaceHref } from "../../routes/paths";
import { fieldStatus, useServerError, type FieldProblem } from "../../ui/feedback";
import { formatDate } from "../../ui/format";
import { Actions, PageFailure } from "../../ui/layout";
import { ConfirmDialog } from "../../ui/overlay/Dialogs";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../../ui/states/PageSkeleton";
import { reachesSection } from "../../workspace-session/capabilities";
import { trustCenterKeys } from "../queries";
import {
  TRUST_CENTER_SUMMARY_MAX_CHARS,
  TRUST_CENTER_TITLE_MAX_CHARS,
  type PublishDocumentInput,
} from "../types";

type Field = "documentId" | "version" | "publicTitle" | "publicSummary";

type PendingDisclosureConfirm = {
  document: EvidenceDocument;
  input: PublishDocumentInput;
};

function documentOptionLabel(doc: EvidenceDocument): string {
  const classification = classificationLabels[doc.classification];
  return classification ? `${doc.title} · ${classification}` : doc.title;
}

function requiresDisclosureConfirm(doc: EvidenceDocument): boolean {
  return doc.classification === "internal"
    || doc.classification === "confidential"
    || doc.classification === "restricted";
}

function titleProblem(value: string): FieldProblem<Field> | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if ([...trimmed].length > TRUST_CENTER_TITLE_MAX_CHARS || /\p{Cc}/u.test(trimmed)) {
    return {
      field: "publicTitle",
      message: `Enter a public title of up to ${TRUST_CENTER_TITLE_MAX_CHARS} characters.`,
    };
  }
  return null;
}

function summaryProblem(value: string): FieldProblem<Field> | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if ([...trimmed].length > TRUST_CENTER_SUMMARY_MAX_CHARS) {
    return {
      field: "publicSummary",
      message: `Enter a public summary of up to ${TRUST_CENTER_SUMMARY_MAX_CHARS} characters.`,
    };
  }
  return null;
}

/**
 * DESIGN.md pattern 2: form drawer for selecting an existing evidence document (and version)
 * to publish on the public Trust Center.
 */
export default function PublishDocumentDrawer({
  access,
  isOpen,
  busy,
  error,
  onClose,
  onSubmit,
}: {
  access: WorkspaceAccess;
  isOpen: boolean;
  busy: boolean;
  error: string;
  onClose: () => void;
  onSubmit: (input: PublishDocumentInput) => void;
}) {
  const canReadDocuments = reachesSection(access, "evidenceDocuments");
  const [search, setSearch] = useState("");
  const [chosen, setChosen] = useState<EvidenceDocument>();
  const [version, setVersion] = useState<number>();
  const [publicTitle, setPublicTitle] = useState("");
  const [publicSummary, setPublicSummary] = useState("");
  const [problem, setProblem] = useState<FieldProblem<Field> | null>(null);
  const [pendingConfirm, setPendingConfirm] = useState<PendingDisclosureConfirm | null>(null);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  const wasBusyRef = useRef(busy);

  const serverError = useServerError(error, problem);

  useEffect(() => {
    if (!isOpen) {
      setPendingConfirm(null);
      return;
    }
    setSearch("");
    setChosen(undefined);
    setVersion(undefined);
    setPublicTitle("");
    setPublicSummary("");
    setProblem(null);
    setPendingConfirm(null);
  }, [isOpen]);

  useEffect(() => {
    const wasBusy = wasBusyRef.current;
    wasBusyRef.current = busy;
    if ((wasBusy && !busy) || error) {
      setPendingConfirm(null);
    }
  }, [busy, error]);

  useEffect(() => {
    if (focusInvalid) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalid]);

  const trimmedSearch = search.trim();
  const documentsQuery = useInfiniteQuery({
    queryKey: trustCenterKeys.evidenceDocuments(access, trimmedSearch),
    queryFn: ({ pageParam, signal }) =>
      listDocuments({ search: trimmedSearch, classification: null }, pageParam, signal),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
    enabled: isOpen && canReadDocuments,
  });

  const documents = documentsQuery.data?.pages.flatMap((page) => page.documents) ?? [];
  const chosenId = chosen?.id ?? "";

  const versionsQuery = useInfiniteQuery({
    queryKey: trustCenterKeys.evidenceDocumentVersions(access, chosenId),
    queryFn: ({ pageParam, signal }) => loadDocument(chosenId, pageParam, signal),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
    enabled: isOpen && canReadDocuments && chosenId !== "",
  });

  const versions = versionsQuery.data?.pages.flatMap((page) => page.versions) ?? [];
  const latestVersion = versions[0]?.version;

  useEffect(() => {
    if (chosenId && version === undefined && latestVersion !== undefined) {
      setVersion(latestVersion);
    }
  }, [chosenId, version, latestVersion]);

  const documentOptions = [
    ...(chosen && !documents.some(({ id }) => id === chosen.id) ? [chosen] : []),
    ...documents,
  ].map((doc) => ({ value: doc.id, label: documentOptionLabel(doc) }));

  function selectDocument(id: string) {
    const next = documents.find((doc) => doc.id === id) ?? (chosen?.id === id ? chosen : undefined);
    setChosen(next);
    setVersion(undefined);
    setPendingConfirm(null);
    if (problem?.field === "documentId" || problem?.field === "version") setProblem(null);
  }

  const noDocumentsInWorkspace = canReadDocuments
    && documentsQuery.data !== undefined
    && documents.length === 0
    && trimmedSearch === ""
    && !chosen;

  const versionsPending = Boolean(chosen)
    && (versionsQuery.isPending || (versionsQuery.isFetching && versions.length === 0));
  const versionsFailed = Boolean(chosen) && versionsQuery.isError && versions.length === 0;
  const versionsMissing = Boolean(chosen) && !versionsPending && !versionsFailed && versions.length === 0;
  const versionUnready = Boolean(chosen) && (versionsPending || versionsFailed || version === undefined);

  const disabledReason = !canReadDocuments
    ? "Your workspace capabilities do not include reading Evidence documents."
    : documentsQuery.isPending
      ? "Wait for Evidence documents to load."
      : documentsQuery.isError && documents.length === 0
        ? "Retry loading Evidence documents to choose one."
        : noDocumentsInWorkspace
          ? "Upload an evidence document before publishing to the Trust Center."
          : !chosen
            ? "Choose an evidence document before publishing."
            : versionsPending
              ? "Wait for document versions to load."
              : versionsFailed
                ? "Retry loading document versions before publishing."
                : versionsMissing
                  ? "This document has no uploaded versions to publish."
                  : version === undefined
                    ? "Choose a version before publishing."
                    : undefined;

  function submit() {
    if (busy || disabledReason || versionUnready) return;
    const next = (!chosen ? { field: "documentId" as const, message: "Choose an evidence document." } : null)
      ?? (chosen && version === undefined
        ? { field: "version" as const, message: "Choose a version." }
        : null)
      ?? titleProblem(publicTitle)
      ?? summaryProblem(publicSummary);
    setProblem(next);
    if (next || !chosen || version === undefined) {
      setFocusInvalid((count) => count + 1);
      return;
    }
    const trimmedTitle = publicTitle.trim();
    const trimmedSummary = publicSummary.trim();
    const publishInput: PublishDocumentInput = {
      documentId: chosen.id,
      version,
      ...(trimmedTitle ? { publicTitle: trimmedTitle } : {}),
      ...(trimmedSummary ? { publicSummary: trimmedSummary } : {}),
    };
    if (requiresDisclosureConfirm(chosen)) {
      setPendingConfirm({ document: chosen, input: publishInput });
      return;
    }
    serverError.submitted();
    onSubmit(publishInput);
  }

  const isDirty = search !== "" || chosen !== undefined || publicTitle !== "" || publicSummary !== "";

  return (
    <>
      <FormDrawer
        isOpen={isOpen}
        title="Publish document"
        subtitle="Selected evidence documents become readable on the public Trust Center."
        submitLabel="Publish document"
        isSubmitting={busy}
        isDirty={isDirty}
        disabledReason={disabledReason}
        error={serverError.shown || undefined}
        onFormChange={serverError.edited}
        formRef={form}
        onClose={onClose}
        onSubmit={submit}
      >
      {!canReadDocuments ? (
        <PageFailure
          kind="denied"
          headingLevel={3}
          announcement="status"
          title="Evidence documents cannot be listed"
          description="Reading Evidence documents requires contribution access. Ask a workspace administrator to update your presets."
        />
      ) : (
        <>
          <TextInput
            label="Search evidence documents"
            type="search"
            value={search}
            onChange={setSearch}
            isDisabled={busy}
          />
          {documentsQuery.isPending ? (
            <RegionSkeleton label="Loading evidence documents" rows={2} />
          ) : documentsQuery.isError && documents.length === 0 ? (
            <PageFailure
              kind="load"
              headingLevel={3}
              title="Could not load Evidence documents"
              onRetry={() => void documentsQuery.refetch()}
            />
          ) : noDocumentsInWorkspace ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title="No evidence documents yet"
              description="Upload a document in Evidence, then publish it to the Trust Center."
              actions={
                <Link href={workspaceHref("evidence", { section: "documents" })} hasUnderline>
                  Open Evidence documents
                </Link>
              }
            />
          ) : (
            <>
              <Selector
                label="Evidence document"
                placeholder={documentOptions.length === 0 ? "No documents match" : "Choose a document"}
                value={chosenId}
                onChange={(value) => { if (value) selectDocument(value); }}
                options={documentOptions}
                status={fieldStatus(problem, "documentId")}
                isDisabled={busy || documentOptions.length === 0}
              />
              {documentsQuery.hasNextPage && (
                <Actions align="start">
                  <Button
                    label="Load more documents"
                    variant="ghost"
                    isLoading={documentsQuery.isFetchingNextPage}
                    isDisabled={busy}
                    onClick={() => void documentsQuery.fetchNextPage()}
                  />
                </Actions>
              )}
              {chosen && (
                versionsQuery.isError && versions.length === 0 ? (
                  <PageFailure
                    kind="load"
                    headingLevel={3}
                    title="Could not load document versions"
                    onRetry={() => void versionsQuery.refetch()}
                  />
                ) : (
                  <>
                    <Selector
                      label="Version"
                      placeholder={versionsQuery.isPending ? "Loading versions" : "Choose a version"}
                      value={version === undefined ? "" : String(version)}
                      onChange={(value) => {
                        if (value) {
                          setVersion(Number(value));
                          if (problem?.field === "version") setProblem(null);
                        }
                      }}
                      options={versions.map((item) => ({
                        value: String(item.version),
                        label: `Version ${item.version}, uploaded ${formatDate(item.uploadedAt)}`,
                      }))}
                      status={fieldStatus(problem, "version")}
                      isDisabled={busy || versions.length === 0}
                    />
                    {versionsQuery.hasNextPage && (
                      <Actions align="start">
                        <Button
                          label="Load older versions"
                          variant="ghost"
                          isLoading={versionsQuery.isFetchingNextPage}
                          isDisabled={busy}
                          onClick={() => void versionsQuery.fetchNextPage()}
                        />
                      </Actions>
                    )}
                  </>
                )
              )}
            </>
          )}
          <TextInput
            label="Public title"
            description="Shown instead of the evidence document title."
            placeholder={chosen?.title}
            value={publicTitle}
            onChange={(value) => {
              setPublicTitle(value);
              if (problem?.field === "publicTitle") setProblem(null);
            }}
            onBlur={() => {
              if (publicTitle.trim()) setProblem((current) => current ?? titleProblem(publicTitle));
            }}
            status={fieldStatus(problem, "publicTitle")}
            isOptional
            isDisabled={busy}
          />
          <TextArea
            label="Public summary"
            description="Shown under the document title on the public Trust Center."
            value={publicSummary}
            onChange={(value) => {
              setPublicSummary(value);
              if (problem?.field === "publicSummary") setProblem(null);
            }}
            onBlur={() => {
              if (publicSummary.trim()) setProblem((current) => current ?? summaryProblem(publicSummary));
            }}
            status={fieldStatus(problem, "publicSummary")}
            rows={3}
            maxLength={TRUST_CENTER_SUMMARY_MAX_CHARS}
            isOptional
            isDisabled={busy}
          />
        </>
      )}
      </FormDrawer>
      <OverlayPresence value={pendingConfirm}>
        {(pending) => {
          const classificationLabel = classificationLabels[pending.document.classification];
          const displayTitle = pending.input.publicTitle ?? pending.document.title;
          return (
            <ConfirmDialog
              isOpen
              onClose={() => {
                if (!busy) setPendingConfirm(null);
              }}
              title={`Publish ${classificationLabel} document publicly?`}
              description={`"${displayTitle}" is classified ${classificationLabel}. Publishing makes it downloadable by anyone with the Trust Center link. You can withdraw it later.`}
              actionLabel="Publish publicly"
              actionVariant="primary"
              isBusy={busy}
              onConfirm={() => {
                serverError.submitted();
                onSubmit({ ...pending.input, confirmNonPublicDisclosure: true });
              }}
            />
          );
        }}
      </OverlayPresence>
    </>
  );
}
