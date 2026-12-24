import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useNumberedPages } from "../data/useNumberedPages";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import {
  EmptyState,
  Facts,
  InlineFacts,
  PageFailure,
  RecordPages,
  Region,
} from "../ui/layout";
import { ProofList, ProofRow } from "../ui/layout/ProofRows";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { changesControl } from "../workspace-session/capabilities";
import { DocumentPinDrawer } from "./DocumentPinDrawer";
import { listDocumentPins, type DocumentPin, type DocumentPinPage } from "./documentPinsTransport";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import type { Control } from "./transport";
import { UnlinkEvidenceDialog, unlinkItem } from "./UnlinkEvidenceDialog";
import { useConfirmDocument } from "./useConfirmDocument";
import { useDocumentPinAction } from "./useDocumentPinAction";

const nextBeforeOf = (page: DocumentPinPage) => page.nextBefore;

/** The control changed since the document was linked, and no evidence item's row says so: a row speaks for its newest document only. */
const needsReview = (pin: DocumentPin) => pin.changedControlRevision !== undefined && !pin.newestOnItem;

function DocumentPinsPending() {
  const { t } = useTranslation("controls-frameworks");
  return <RegionSkeleton label={t("loadingPinnedDocuments")} rows={2} />;
}

export default function ControlDocumentPins({
  access,
  control,
  refreshToken,
  openPinSignal = 0,
  hideWhenEmpty = false,
  onAccessError,
  onEvidenceChange,
}: {
  access: WorkspaceAccess;
  control: Control;
  refreshToken?: number;
  openPinSignal?: number;
  hideWhenEmpty?: boolean;
  onAccessError: (failure: unknown) => boolean;
  onEvidenceChange?: () => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [inspected, setInspected] = useState<DocumentPin | null>(null);
  const [unlinking, setUnlinking] = useState<DocumentPin | null>(null);
  const opener = useRef<HTMLButtonElement>(null);
  const wasDrawerOpen = useRef(false);
  const handledOpen = useRef(openPinSignal);
  const canChange = !control.retirement && changesControl(access, control);

  const read = useCallback(
    (before: string | null, signal: AbortSignal) => listDocumentPins(access, control.id, before, signal),
    [access, control.id],
  );
  const list = useNumberedPages<DocumentPinPage>(read, nextBeforeOf, onAccessError);
  const { data: page, busy: listBusy, reload: load } = list;
  const listError = list.failedPage === 1;
  const { confirm, isConfirming } = useConfirmDocument(access, control.id, onAccessError, () => {
    void load();
    onEvidenceChange?.();
  });

  const initialRefresh = useRef(refreshToken);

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

  useEffect(() => {
    if (openPinSignal > handledOpen.current && canChange) {
      handledOpen.current = openPinSignal;
      pinAction.clear();
      setDrawerOpen(true);
    }
  }, [openPinSignal, canChange, pinAction]);

  const overlays = (
    <>
      <DocumentPinDrawer
        isOpen={drawerOpen}
        access={access}
        onAccessError={onAccessError}
        busy={pinAction.busy}
        error={pinAction.error}
        onPin={(next, source) => void pinAction.pin(next, { afterUpload: source.uploaded })}
        onClose={() => setDrawerOpen(false)}
      />
      <OverlayPresence value={unlinking}>
        {(pin) => (
          <UnlinkEvidenceDialog
            access={access}
            controlId={control.id}
            evidence={{ kind: "document", id: pin.id, title: pin.documentTitle, documentId: pin.documentId, version: pin.version }}
            onAccessError={onAccessError}
            onClose={() => setUnlinking(null)}
            onUnlinked={() => {
              setUnlinking(null);
              void load();
              onEvidenceChange?.();
            }}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={inspected}>
        {(pin) => (
          <InfoDrawer
            title={pin.documentTitle}
            subtitle={t("versionNumber", { value: pin.version })}
            isOpen
            onClose={() => setInspected(null)}
          >
            <Facts placement="peek" aria-label={t("pinnedDocumentDetails")}>
              <MetadataListItem label={t("file")}>{pin.fileName}</MetadataListItem>
              <MetadataListItem label={t("evidenceDate")}><DateText value={pin.evidenceOn} /></MetadataListItem>
              <MetadataListItem label={t("uploaded")}>
                <DateText value={pin.uploadedAt} withTime /><ThroughApiToken name={pin.uploadedThrough} />
              </MetadataListItem>
              <MetadataListItem label={t("pinnedBy")}>
                <Person person={{ id: pin.pinnedByMemberId, displayName: pin.pinnedByName ?? "", active: true }} inline />
              </MetadataListItem>
              <MetadataListItem label={t("pinnedOn")}><DateText value={pin.pinnedAt} withTime /></MetadataListItem>
              {pin.confirmedAt && pin.confirmedByMemberId && (
                <MetadataListItem label={t("confirmedStillValid")}>
                  <Person person={{ id: pin.confirmedByMemberId, displayName: pin.confirmedByName ?? "", active: true }} inline /> <DateText value={pin.confirmedAt} withTime />
                </MetadataListItem>
              )}
              {pin.digest && (
                <MetadataListItem label={t("sha256")}>
                  <Identifier value={pin.digest} label={t("sha256Hash")} />
                </MetadataListItem>
              )}
            </Facts>
          </InfoDrawer>
        )}
      </OverlayPresence>
    </>
  );

  if (hideWhenEmpty && !listError && (!page || page.pins.length === 0)) {
    return overlays;
  }

  return (
    <Region
      title={t("pinnedDocuments")}
      level={sectionLevel}
      headingId="document-pins-heading"
      actions={canChange && !hideWhenEmpty ? (
        <Button ref={opener} label={t("pinDocument")} variant="secondary" onClick={() => { pinAction.clear(); setDrawerOpen(true); }} />
      ) : undefined}
    >
      {overlays}
      {listBusy && !page && <DocumentPinsPending />}
      {listError && (
        <PageFailure
          kind="load"
          title={t("couldNotLoadPinnedDocuments")}
          onRetry={list.retry}
        />
      )}
      {page?.pins.length ? (
        <ProofList label={t("pinnedDocumentVersions")}>
          {page.pins.map((item) => (
            <ProofRow
              key={item.id}
              tone="idle"
              isFile
              title={item.documentTitle}
              detail={(
                <InlineFacts
                  items={[
                    item.fileName,
                    t("versionNumber", { value: item.version }),
                    needsReview(item) && t("controlChangedReviewDocument"),
                    item.newerVersionExists && t("pinNewer", { latest: item.latestVersion, pinned: item.version }),
                  ]}
                />
              )}
              state={t("evidenceDate")}
              date={item.evidenceOn}
              openHint={t("inspectDetails")}
              onOpen={() => setInspected(item)}
              menu={canChange ? (
                <MoreMenu label={t("moreActionsFor1", { value: item.documentTitle })} isDisabled={isConfirming} items={[
                  ...(needsReview(item) && item.digest ? [{ label: t("confirmStillValid"), onClick: () => confirm({ ...item, pinId: item.id, title: item.documentTitle, revision: item.changedControlRevision! }) }, { type: "divider" as const }] : []),
                  unlinkItem(t("unlinkEvidence"), () => setUnlinking(item)),
                ]} />
              ) : undefined}
            />
          ))}
        </ProofList>
      ) : page && (
        <EmptyState
          headingLevel={subsectionLevel}
          variant="first-use"
          placement="region"
          hint={t("pinAVersionFromEvidenceDocumentsToKeep")}
        >
          {t("noPinnedDocuments")}
        </EmptyState>
      )}
      <RecordPages label={t("pinnedDocumentPages")} page={list.page} hasMore={list.hasMore}
        pageSize={REGISTER_PAGE_SIZE} itemCount={page?.pins.length ?? 0}
        isDisabled={listBusy} onChange={list.goTo}
        failure={list.failedPage !== null && list.failedPage > 1
          ? { title: t("couldNotLoadMorePinnedDocuments"), onRetry: list.retry, isRetrying: listBusy }
          : undefined} />
    </Region>
  );
}
