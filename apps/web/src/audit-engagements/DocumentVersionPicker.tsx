import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Selector } from "@astryxdesign/core/Selector";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { listDocumentPins, type DocumentPin } from "../controls/documentPinsTransport";
import { listControls, type Control } from "../controls/transport";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { REQUEST_TIMEOUT_MS } from "../evidence-documents/transport";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { DateText } from "../ui/DateText";
import { PeriodAnswerText, PeriodCheckFailure, reviewBlockedReason } from "./EngagementStates";
import { isAuthError } from "./helpers";
import type { PeriodRecord } from "./types";
import { usePeriodPreview } from "./usePeriodPreview";

const bounded = (signal: AbortSignal) => AbortSignal.any([signal, AbortSignal.timeout(REQUEST_TIMEOUT_MS)]);

/** Appends a further page, skipping records the earlier pages already hold. */
function appendPage<T extends { id: string }>(current: T[] | undefined, page: T[], before: string | null): T[] {
  if (!before || !current) return page;
  return [...current, ...page.filter((item) => !current.some(({ id }) => id === item.id))];
}

export type SelectedDocumentPin = { pin: DocumentPin; controlTitle: string };

/** A document version the engagement already holds; any pin of the same version names it. */
export type HeldDocumentVersion = { documentId: string; version: number };

export function documentRecord({ pin }: SelectedDocumentPin): PeriodRecord {
  return { kind: "document_version", controlId: pin.controlId, pinId: pin.id };
}

/** Choose document versions pinned to controls; the engagement freezes each version and its digest. */
export default function DocumentVersionPicker({
  access, periodFrom, periodUntil, selected, held = [], atLimit, disabled, inDrawer = false, onSelect, onRemove, onAuthFailure,
}: {
  access: WorkspaceAccess;
  periodFrom: string;
  periodUntil: string;
  selected: readonly SelectedDocumentPin[];
  /** Versions the engagement already holds: offered as added, never to select again. */
  held?: readonly HeldDocumentVersion[];
  atLimit: boolean;
  disabled: boolean;
  /**
   * A section of a drawer (DESIGN.md 4.1 and 4.2): no frame, a drawer section heading, and `Browse documents` at the
   * end of the heading row, full width under it below 640 px.
   */
  inDrawer?: boolean;
  onSelect: (item: SelectedDocumentPin) => void;
  onRemove: (item: SelectedDocumentPin) => void;
  onAuthFailure: (failure?: ApiError) => void;
}) {
  const [controls, setControls] = useState<Control[]>();
  const [olderControls, setOlderControls] = useState<string | null>(null);
  const [loadingControls, setLoadingControls] = useState(false);
  const [control, setControl] = useState<Control>();
  const [pins, setPins] = useState<DocumentPin[]>();
  const [olderPins, setOlderPins] = useState<string | null>(null);
  const [loadingPins, setLoadingPins] = useState(false);
  const [error, setError] = useState("");
  const [browsing, setBrowsing] = useState(false);
  const narrow = useIsNarrow();
  const controlsRead = useRef<AbortController | null>(null);
  const reading = useRef<AbortController | null>(null);

  const readControls = useCallback((before: string | null) => {
    if (access.role !== "operator") return;
    controlsRead.current?.abort();
    const controller = new AbortController();
    controlsRead.current = controller;
    setLoadingControls(true);
    setError("");
    listControls(access, before, bounded(controller.signal)).then(
      (page) => {
        if (controller.signal.aborted) return;
        setControls((current) => appendPage(current, page.controls, before));
        setOlderControls(page.nextBefore);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(failure)) onAuthFailure(failure);
        else setError("Could not load controls.");
      },
    ).finally(() => { if (!controller.signal.aborted) setLoadingControls(false); });
  }, [access, onAuthFailure]);

  useEffect(() => {
    if (!browsing) return;
    readControls(null);
    return () => {
      controlsRead.current?.abort();
      reading.current?.abort();
    };
  }, [browsing, readControls]);

  function readPins(next: Control, before: string | null) {
    setError("");
    reading.current?.abort();
    const controller = new AbortController();
    reading.current = controller;
    setLoadingPins(true);
    listDocumentPins(access, next.id, before, bounded(controller.signal)).then(
      (page) => {
        if (controller.signal.aborted) return;
        setPins((current) => appendPage(current, page.pins, before));
        setOlderPins(page.nextBefore);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(failure)) onAuthFailure(failure);
        else setError("Could not load pinned documents.");
      },
    ).finally(() => { if (!controller.signal.aborted) setLoadingPins(false); });
  }

  function chooseControl(id: string) {
    const next = controls?.find((item) => item.id === id);
    if (!next) return;
    setControl(next);
    setPins(undefined);
    setOlderPins(null);
    readPins(next, null);
  }

  const records = useMemo<PeriodRecord[]>(() => (pins ?? []).map((pin) => ({
    kind: "document_version", controlId: pin.controlId, pinId: pin.id,
  })), [pins]);
  const preview = usePeriodPreview({ periodFrom, periodUntil, records, onAuthFailure });
  const answerOf = (pin: DocumentPin) => preview.periodValid
    ? preview.answerFor({ kind: "document_version", controlId: pin.controlId, pinId: pin.id }) : undefined;
  const isSelected = (pin: DocumentPin) => selected.some((item) => item.pin.documentId === pin.documentId && item.pin.version === pin.version);
  const isHeld = (pin: DocumentPin) => held.some((item) => item.documentId === pin.documentId && item.version === pin.version);
  const canSelect = (pin: DocumentPin) => !disabled && !atLimit && !isSelected(pin) && !isHeld(pin)
    && answerOf(pin)?.status === "in_period";
  const browse = !browsing && (
    <Button label="Browse documents" variant="secondary" className="engagements-touch-action"
      width={inDrawer && narrow ? "100%" : undefined} isDisabled={disabled} onClick={() => setBrowsing(true)} />
  );
  const heading = (
    <Heading level={3} accessibilityLevel={inDrawer ? 2 : undefined} id="engagement-document-picker-heading">Documents</Heading>
  );

  return (
    <VStack as="section" aria-labelledby="engagement-document-picker-heading" gap={3}
      className={inDrawer ? undefined : "engagements-subpanel"}>
      {inDrawer && !narrow ? (
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">{heading}{browse}</HStack>
      ) : heading}
      <Text as="p" color="secondary">Select a document version pinned to a control. Its evidence date must fall in the period.</Text>
      {inDrawer && narrow && browse}
      {preview.failed && <PeriodCheckFailure onRetry={preview.retry} />}
      {error && <Banner status="error" role="alert" title={error} />}
      {!inDrawer && browse && <HStack>{browse}</HStack>}
      {browsing && !controls && !error && <Spinner label="Loading controls" />}
      {controls && (
        <Selector
          label="Control"
          placeholder="Choose a control"
          value={control?.id ?? ""}
          onChange={(value) => { if (value) chooseControl(value); }}
          options={controls.map((item) => ({ value: item.id, label: item.title }))}
          isDisabled={disabled}
        />
      )}
      {olderControls && (
        <HStack>
          <Button label="Load older controls" variant="secondary" className="engagements-touch-action"
            isDisabled={disabled} isLoading={loadingControls} onClick={() => readControls(olderControls)} />
        </HStack>
      )}
      {control && !pins && !error && <Spinner label="Loading pinned documents" />}
      {pins?.length === 0 && (
        <Text as="p" color="secondary">No documents are pinned to this control. Pin one from the control first.</Text>
      )}
      {pins?.map((pin) => (
        <HStack key={pin.id} gap={2} wrap="wrap" justify="between" className="engagements-picker-row">
          <VStack gap={1}>
            <Text weight="semibold">{pin.documentTitle}</Text>
            <Text type="supporting">Version {pin.version} · Evidence date <DateText value={pin.evidenceOn} /> · Uploaded <DateText value={pin.uploadedAt} /><ThroughApiToken name={pin.uploadedThrough} /></Text>
            {preview.periodValid && <PeriodAnswerText answer={answerOf(pin)} failed={preview.failed} />}
          </VStack>
          <Button label={isHeld(pin) ? "Already added" : isSelected(pin) ? "Selected" : "Select"} variant="secondary"
            className="engagements-touch-action" isDisabled={!canSelect(pin)}
            tooltip={preview.periodValid && !disabled && !isSelected(pin) && !isHeld(pin)
              ? reviewBlockedReason(answerOf(pin), preview.failed) : undefined}
            onClick={() => { if (canSelect(pin) && control) onSelect({ pin, controlTitle: control.title }); }} />
        </HStack>
      ))}
      {control && pins && olderPins && (
        <HStack>
          <Button label="Load older documents" variant="secondary" className="engagements-touch-action"
            isDisabled={disabled} isLoading={loadingPins} onClick={() => readPins(control, olderPins)} />
        </HStack>
      )}
      {selected.length > 0 && (
        <VStack gap={2} aria-label="Selected documents">
          {selected.map((item) => (
            <HStack key={item.pin.id} gap={2} wrap="wrap" justify="between" className="engagements-picker-row">
              <VStack gap={0}>
                <Text weight="semibold">{item.pin.documentTitle}, version {item.pin.version}</Text>
                <Text type="supporting">{item.controlTitle}</Text>
              </VStack>
              <Button label="Remove" variant="ghost" className="engagements-touch-action" isDisabled={disabled}
                onClick={() => onRemove(item)} />
            </HStack>
          ))}
        </VStack>
      )}
    </VStack>
  );
}
