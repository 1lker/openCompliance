import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Selector, SelectorOption, type SelectorOptionData } from "@astryxdesign/core/Selector";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { pinDocumentVersion } from "../controls/documentPinsTransport";
import { isControlDate } from "../controls/transport";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import { Actions } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  ControlPinFields,
  invalidateAfterDocumentPin,
  pinControlHref,
  pinFailureMessage,
  todayUtcIso,
  usePinControlChoices,
} from "./controlPinning";
import type { DocumentVersion } from "./transport";

function renderWrappedValue(option: SelectorOptionData) {
  return <BreakAtSeparators value={option.label ?? option.value} />;
}

function renderWrappedOption(option: SelectorOptionData) {
  return <SelectorOption label={renderWrappedValue(option)} />;
}

/**
 * Wide form drawer opened from `DocumentPeek` to pin a document version directly to one or more
 * controls the signed-in member can change.
 */
export function PinToControlDrawer({
  isOpen,
  access,
  documentId,
  documentTitle,
  versions,
  defaultVersion,
  hasMoreVersions,
  isLoadingMoreVersions,
  onLoadMoreVersions,
  onClose,
  onPinned,
  onAccessChange,
}: {
  isOpen: boolean;
  access: WorkspaceAccess;
  documentId: string;
  documentTitle: string;
  versions: readonly DocumentVersion[];
  defaultVersion: DocumentVersion | null;
  hasMoreVersions: boolean;
  isLoadingMoreVersions: boolean;
  onLoadMoreVersions: () => void;
  onClose: () => void;
  onPinned: () => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const defaultVersionNumber = defaultVersion?.version ?? null;
  const [selectedVersion, setSelectedVersion] = useState<number | null>(defaultVersionNumber);
  const [selectedControlIds, setSelectedControlIds] = useState<string[]>([]);
  const [evidenceOn, setEvidenceOn] = useState<ISODateString | undefined>(() => todayUtcIso());
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const controller = useRef<AbortController | null>(null);
  const pinRequestIds = useRef<Map<string, string>>(new Map());
  const pinnedControlIds = useRef<Set<string>>(new Set());

  const controlChoices = usePinControlChoices(access, isOpen, onAccessChange);

  useEffect(() => {
    if (!isOpen) return;
    setSelectedVersion(defaultVersionNumber);
    setSelectedControlIds([]);
    setEvidenceOn(todayUtcIso());
    setSubmitted(false);
    setError(null);
    pinRequestIds.current.clear();
    pinnedControlIds.current.clear();
  }, [isOpen, documentId, defaultVersionNumber]);

  useEffect(() => () => controller.current?.abort(), []);

  const activeVersion = versions.find((item) => item.version === selectedVersion) ?? defaultVersion;
  const versionProblem = activeVersion === null ? "Choose a version." : null;
  const controlsProblem = selectedControlIds.length === 0 ? "Choose at least one control." : null;
  const dateProblem = !evidenceOn || !isControlDate(evidenceOn) ? "Enter the evidence date." : null;
  const missing = versionProblem ?? controlsProblem ?? dateProblem;

  function requestIdFor(controlId: string, revision: number, version: number, date: string): string {
    const key = `${controlId}:${revision}:${documentId}:${version}:${date}`;
    const existing = pinRequestIds.current.get(key);
    if (existing) return existing;
    const next = createRequestId("pin");
    pinRequestIds.current.set(key, next);
    return next;
  }

  async function submit() {
    setSubmitted(true);
    if (busy || missing || !activeVersion || !evidenceOn) return;
    const targets = selectedControlIds
      .map((id) => controlChoices.controls.find((control) => control.id === id))
      .filter((control): control is NonNullable<typeof control> => control !== undefined);
    if (targets.length === 0) {
      setError("Reload the controls list and choose again.");
      return;
    }

    setBusy(true);
    setError(null);
    controller.current?.abort();
    const currentController = new AbortController();
    controller.current = currentController;

    let pinnedAny = false;
    try {
      for (const control of targets) {
        if (pinnedControlIds.current.has(control.id)) continue;
        try {
          await pinDocumentVersion(
            access,
            control.id,
            control.revision,
            { documentId, version: activeVersion.version, evidenceOn },
            requestIdFor(control.id, control.revision, activeVersion.version, evidenceOn),
            withRequestTimeout(currentController.signal),
          );
          if (currentController.signal.aborted) return;
          pinnedControlIds.current.add(control.id);
          pinnedAny = true;
        } catch (failure) {
          if (currentController.signal.aborted) return;
          if (failure instanceof ApiError && failure.status === 401) {
            onAccessChange?.(failure);
            return;
          }
          if (apiErrorCode(failure) === "revision_changed") {
            void controlChoices.refetch();
          }
          if (pinnedAny) {
            invalidateAfterDocumentPin(queryClient, access, documentId, activeVersion.version);
          }
          setError(pinFailureMessage(failure, control.title, false));
          return;
        }
      }

      invalidateAfterDocumentPin(queryClient, access, documentId, activeVersion.version);
      const message = targets.length === 1
        ? `${documentTitle}, version ${activeVersion.version}, pinned to ${targets[0]!.title}.`
        : `${documentTitle}, version ${activeVersion.version}, pinned to ${targets.length} controls.`;
      toast.done(message, targets.length === 1 ? { href: pinControlHref(targets[0]!.id) } : undefined);
      onPinned();
    } finally {
      if (!currentController.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen && activeVersion !== null}
      title="Pin to control"
      subtitle={documentTitle}
      size="wide"
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Pin to control"
      isSubmitting={busy}
      isDirty={selectedControlIds.length > 0 || selectedVersion !== defaultVersionNumber}
      disabledReason={submitted && missing ? missing : undefined}
      error={error ?? undefined}
    >
      <Selector
        label="Version"
        value={activeVersion ? String(activeVersion.version) : ""}
        onChange={(value) => {
          if (value) {
            setSelectedVersion(Number(value));
            pinnedControlIds.current.clear();
          }
        }}
        options={versions.map((item) => ({
          value: String(item.version),
          label: `Version ${item.version}, uploaded ${formatDate(item.uploadedAt)}${
            item.uploadedThrough ? ` through the API token ${item.uploadedThrough}` : ""}`,
        }))}
        renderOption={renderWrappedOption}
        renderValue={renderWrappedValue}
        isDisabled={busy || versions.length === 0}
      />
      {hasMoreVersions && (
        <Actions stretchBelow="narrow">
          <Button
            label="Load older versions"
            variant="secondary"
            isDisabled={busy}
            isLoading={isLoadingMoreVersions}
            onClick={onLoadMoreVersions}
          />
        </Actions>
      )}
      <ControlPinFields
        label="Controls"
        controls={controlChoices.controls}
        isLoading={controlChoices.isLoading}
        isDenied={controlChoices.isDenied}
        isLoadError={controlChoices.isLoadError}
        hasNextPage={controlChoices.hasNextPage}
        isFetchingNextPage={controlChoices.isFetchingNextPage}
        onFetchNextPage={() => void controlChoices.fetchNextPage()}
        onRetryLoad={() => void controlChoices.refetch()}
        selectedIds={selectedControlIds}
        onSelectIds={setSelectedControlIds}
        evidenceOn={evidenceOn}
        onEvidenceOnChange={setEvidenceOn}
        controlsProblem={submitted ? controlsProblem : null}
        evidenceOnProblem={submitted ? dateProblem : null}
        showDateWhenEmpty
        isDisabled={busy}
      />
    </FormDrawer>
  );
}
