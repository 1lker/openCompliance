import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Icon } from "@astryxdesign/core/Icon";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { Actions, InlineRow, PageFailure, Region, Rows, TightStack } from "../ui/layout";
import { focusAfterClosingModals } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { changesControl } from "../workspace-session/capabilities";
import { DocumentPinDrawer } from "./DocumentPinDrawer";
import { listDocumentPins, type DocumentPin, type DocumentPinPage } from "./documentPinsTransport";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import type { Control } from "./transport";
import { useDocumentPinAction } from "./useDocumentPinAction";

export function PinnedDocumentFacts({ pin }: { pin: DocumentPin }) {
  return (
    <TightStack>
      <Text type="supporting" color="secondary">
        Version {pin.version} · {pin.fileName} · Evidence date <DateText value={pin.evidenceOn} /> · Uploaded <DateText value={pin.uploadedAt} withTime /><ThroughApiToken name={pin.uploadedThrough} />
      </Text>
      <InlineRow>
        <Text type="supporting" color="secondary">SHA-256</Text>
        <Identifier value={pin.digest} label="SHA-256 hash" />
        <Text type="supporting" color="secondary">· Pinned by</Text>
        <Person person={{ id: pin.pinnedByMemberId, displayName: pin.pinnedByName ?? "", active: true }} />
        <Text type="supporting" color="secondary">on <DateText value={pin.pinnedAt} withTime /></Text>
      </InlineRow>
      {pin.newerVersionExists && (
        <InlineRow wrap="nowrap" fill="end">
          <Icon icon="info" size="sm" color="secondary" />
          <Text color="secondary">Version {pin.latestVersion} is newer. Operators can pin it; this pin stays on version {pin.version}.</Text>
        </InlineRow>
      )}
    </TightStack>
  );
}

function DocumentPinsPending() {
  return <RegionSkeleton label="Loading pinned documents" rows={2} />;
}

export default function ControlDocumentPins({ access, control, refreshToken, onAccessError, onEvidenceChange }: {
  access: WorkspaceAccess;
  control: Control;
  refreshToken?: number;
  onAccessError: (failure: unknown) => boolean;
  onEvidenceChange?: () => void;
}) {
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const [page, setPage] = useState<DocumentPinPage>();
  const [listBusy, setListBusy] = useState(true);
  const [listError, setListError] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const listing = useRef<AbortController | null>(null);
  const opener = useRef<HTMLButtonElement>(null);
  const wasDrawerOpen = useRef(false);

  const load = useCallback(async (before: string | null = null) => {
    listing.current?.abort();
    const controller = new AbortController();
    listing.current = controller;
    const { signal } = controller;
    setListBusy(true);
    setListError(false);
    try {
      const next = await listDocumentPins(access, control.id, before, withRequestTimeout(signal));
      if (signal.aborted) return;
      setPage((previous) => before && previous ? { ...next, pins: [...previous.pins, ...next.pins] } : next);
    } catch (failure) {
      if (!signal.aborted && !onAccessError(failure)) setListError(true);
    } finally {
      if (!signal.aborted) setListBusy(false);
    }
  }, [access, control.id, onAccessError]);

  const initialRefresh = useRef(refreshToken);

  useEffect(() => {
    void load();
    return () => listing.current?.abort();
  }, [load]);

  useEffect(() => {
    if (refreshToken !== initialRefresh.current) {
      initialRefresh.current = refreshToken;
      void load();
    }
  }, [refreshToken, load]);

  useLayoutEffect(() => {
    const hadDrawer = wasDrawerOpen.current;
    wasDrawerOpen.current = drawerOpen;
    if (hadDrawer && !drawerOpen) {
      return focusAfterClosingModals(() => opener.current);
    }
  }, [drawerOpen]);

  const pinAction = useDocumentPinAction({
    access,
    control,
    onAccessError,
    onPinned: () => {
      setDrawerOpen(false);
      void load();
      onEvidenceChange?.();
    },
  });

  return (
    <Region
      title="Pinned documents"
      level={sectionLevel}
      headingId="document-pins-heading"
      actions={changesControl(access, control) ? (
        <Button ref={opener} label="Pin document" variant="secondary" onClick={() => { pinAction.clear(); setDrawerOpen(true); }} />
      ) : undefined}
    >
      {listBusy && !page && <DocumentPinsPending />}
      {listError && (
        <PageFailure
          kind="load"
          title="Could not load pinned documents."
          onRetry={() => void load()}
        />
      )}
      {page?.pins.length ? (
        <Rows aria-label="Pinned document versions">
          {page.pins.map((item) => (
            <ListItem key={item.id} label={item.documentTitle} description={<PinnedDocumentFacts pin={item} />} />
          ))}
        </Rows>
      ) : page && (
        <EmptyState
          isCompact
          headingLevel={subsectionLevel}
          title="No pinned documents"
          description="Pin a version from Evidence documents to keep it with this control."
        />
      )}
      {page?.nextBefore && (
        <Actions>
          <Button label="Load older pins" variant="secondary" isDisabled={listBusy}
            onClick={() => void load(page.nextBefore)} />
        </Actions>
      )}
      <DocumentPinDrawer
        isOpen={drawerOpen}
        access={access}
        onAccessError={onAccessError}
        busy={pinAction.busy}
        error={pinAction.error}
        onPin={(next, source) => void pinAction.pin(next, { afterUpload: source.uploaded })}
        onClose={() => setDrawerOpen(false)}
      />
    </Region>
  );
}
