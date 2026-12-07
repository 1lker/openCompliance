import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { List, ListItem } from "@astryxdesign/core/List";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useStableRequestId } from "../audit-engagements/useStableRequestId";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { REQUEST_TIMEOUT_MS } from "../evidence-documents/transport";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { changesControl } from "../workspace-session/capabilities";
import { DocumentPinDrawer } from "./DocumentPinDrawer";
import { listDocumentPins, pinDocumentVersion, type DocumentPin, type DocumentPinPage, type PinChoice } from "./documentPinsTransport";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import { ControlApiError, type Control } from "./transport";

const bounded = (signal: AbortSignal) => AbortSignal.any([signal, AbortSignal.timeout(REQUEST_TIMEOUT_MS)]);

const pinMessages: Record<string, string> = {
  revision_changed: "The control changed. Reload it, then pin the document again.",
  not_found: "That document version is no longer available.",
};

export function PinnedDocumentFacts({ pin }: { pin: DocumentPin }) {
  return (
    <VStack gap={1}>
      <Text type="supporting" color="secondary">
        Version {pin.version} · {pin.fileName} · Evidence date <DateText value={pin.evidenceOn} /> · Uploaded <DateText value={pin.uploadedAt} withTime /><ThroughApiToken name={pin.uploadedThrough} />
      </Text>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Text type="supporting" color="secondary">SHA-256</Text>
        <Identifier value={pin.digest} label="SHA-256 hash" />
        <Text type="supporting" color="secondary">· Pinned by</Text>
        <Person person={{ id: pin.pinnedByMemberId, displayName: pin.pinnedByName ?? "", active: true }} />
        <Text type="supporting" color="secondary">on <DateText value={pin.pinnedAt} withTime /></Text>
      </HStack>
      {pin.newerVersionExists && (
        <HStack gap={1.5} vAlign="center" className="oc-status-text">
          <Icon icon="info" size="sm" color="secondary" />
          <Text type="supporting">Version {pin.latestVersion} is newer. Operators can pin it; this pin stays on version {pin.version}.</Text>
        </HStack>
      )}
    </VStack>
  );
}

function DocumentPinsPending() {
  return (
    <VStack gap={2} aria-busy="true">
      <VisuallyHidden role="status">Loading pinned documents</VisuallyHidden>
      <VStack gap={2} aria-hidden="true">
        {["min(55%, 15rem)", "min(45%, 12rem)"].map((width) => (
          <VStack key={width} gap={1}>
            <Skeleton width={width} height="var(--spacing-4)" radius={1} />
            <Skeleton width="min(80%, 24rem)" height="var(--spacing-3)" radius={1} />
          </VStack>
        ))}
      </VStack>
    </VStack>
  );
}

export default function ControlDocumentPins({ access, control, onAccessError }: {
  access: WorkspaceAccess;
  control: Control;
  onAccessError: (failure: unknown) => boolean;
}) {
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const [page, setPage] = useState<DocumentPinPage>();
  const [listBusy, setListBusy] = useState(true);
  const [listError, setListError] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const toast = useActionToast();
  const listing = useRef<AbortController | null>(null);
  const action = useRef<AbortController | null>(null);
  const opener = useRef<HTMLButtonElement>(null);
  const [choice, setChoice] = useState<PinChoice>();
  const { getRequestId, rotateRequestId } = useStableRequestId(JSON.stringify([control.id, control.revision, choice]));

  const load = useCallback(async (before: string | null = null) => {
    listing.current?.abort();
    const controller = new AbortController();
    listing.current = controller;
    const { signal } = controller;
    setListBusy(true);
    setListError(false);
    try {
      const next = await listDocumentPins(access, control.id, before, bounded(signal));
      if (signal.aborted) return;
      setPage((previous) => before && previous ? { ...next, pins: [...previous.pins, ...next.pins] } : next);
    } catch (failure) {
      if (!signal.aborted && !onAccessError(failure)) setListError(true);
    } finally {
      if (!signal.aborted) setListBusy(false);
    }
  }, [access, control.id, onAccessError]);

  useEffect(() => {
    void load();
    return () => {
      listing.current?.abort();
      action.current?.abort();
    };
  }, [load]);

  async function pin(next: PinChoice) {
    setChoice(next);
    action.current?.abort();
    const controller = new AbortController();
    action.current = controller;
    setBusy(true);
    setError("");
    try {
      const pinned = await pinDocumentVersion(access, control.id, control.revision, next, getRequestId("pin"), bounded(controller.signal));
      rotateRequestId();
      setDrawerOpen(false);
      toast.done(`${pinned.documentTitle}, version ${pinned.version}, pinned.`);
      opener.current?.focus();
      await load();
    } catch (failure) {
      if (controller.signal.aborted || onAccessError(failure)) return;
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      setError((code && pinMessages[code]) ?? "The document could not be pinned. Try again.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <Region
      title="Pinned documents"
      level={sectionLevel}
      headingId="document-pins-heading"
      actions={changesControl(access, control) ? (
        <Button ref={opener} label="Pin document" variant="secondary" onClick={() => { setError(""); setDrawerOpen(true); }} />
      ) : undefined}
    >
      {listBusy && !page && <DocumentPinsPending />}
      {listError && (
        <Banner status="error" role="alert" title="Could not load pinned documents."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void load()} />} />
      )}
      {page?.pins.length ? (
        <List hasDividers edge="flush" aria-label="Pinned document versions">
          {page.pins.map((item) => (
            <ListItem key={item.id} label={item.documentTitle} description={<PinnedDocumentFacts pin={item} />} />
          ))}
        </List>
      ) : page && (
        <EmptyState
          isCompact
          headingLevel={subsectionLevel}
          title="No pinned documents"
          description="Pin a version from Evidence documents to keep it with this control."
        />
      )}
      {page?.nextBefore && (
        <VStack hAlign="start">
          <Button label="Load older pins" variant="secondary" isDisabled={listBusy}
            onClick={() => void load(page.nextBefore)} />
        </VStack>
      )}
      <DocumentPinDrawer
        isOpen={drawerOpen}
        busy={busy}
        error={error}
        onPin={(next) => void pin(next)}
        onClose={() => { setDrawerOpen(false); opener.current?.focus(); }}
      />
    </Region>
  );
}
