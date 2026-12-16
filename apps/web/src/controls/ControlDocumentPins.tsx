import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useNumberedPages } from "../data/useNumberedPages";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import {
  EmptyState,
  Facts,
  InlineFacts,
  InlineRow,
  ListRow,
  PageFailure,
  RecordPages,
  Region,
  Rows,
  TightStack,
} from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { changesControl } from "../workspace-session/capabilities";
import { DocumentPinDrawer } from "./DocumentPinDrawer";
import { listDocumentPins, type DocumentPin, type DocumentPinPage } from "./documentPinsTransport";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import type { Control } from "./transport";
import { useDocumentPinAction } from "./useDocumentPinAction";

export function PinnedDocumentFacts({ pin }: { pin: DocumentPin }) {
  const { t } = useTranslation("controls-frameworks");
  return (
    <TightStack>
      <InlineFacts
        items={[
          t("version1", { value: pin.version }),
          pin.fileName,
          <>{t("evidenceDate")} <DateText value={pin.evidenceOn} /></>,
        ]}
      />
      {pin.newerVersionExists && (
        <InlineRow wrap="nowrap" fill="end">
          <Icon icon="info" size="sm" color="secondary" />
          <Text type="supporting" color="secondary">
            {t("version")} {pin.latestVersion} {t("isNewerThisPinStaysOnVersion")} {pin.version}.
          </Text>
        </InlineRow>
      )}
    </TightStack>
  );
}

const nextBeforeOf = (page: DocumentPinPage) => page.nextBefore;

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
      <OverlayPresence value={inspected}>
        {(pin) => (
          <InfoDrawer
            title={pin.documentTitle}
            subtitle={t("version1", { value: pin.version })}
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
              <MetadataListItem label={t("sha256")}>
                <Identifier value={pin.digest} label={t("sha256Hash")} />
              </MetadataListItem>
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
        <Rows aria-label={t("pinnedDocumentVersions")}>
          {page.pins.map((item) => {
            const metaText = t("version12EvidenceDate3", { value: item.version, second: item.fileName, third: formatDate(item.evidenceOn) });
            return (
              <ListRow
                key={item.id}
                title={<Text as="span">{item.documentTitle}</Text>}
                meta={(
                  <InlineFacts
                    items={[
                      t("version1", { value: item.version }),
                      item.fileName,
                      <>{t("evidenceDate")} <DateText value={item.evidenceOn} /></>,
                    ]}
                  />
                )}
                metaTitle={metaText}
                activateHint={t("inspectDetails")}
                onActivate={() => setInspected(item)}
                body={item.newerVersionExists ? (
                  <InlineRow wrap="nowrap" fill="end">
                    <Icon icon="info" size="sm" color="secondary" />
                    <Text type="supporting" color="secondary">
                      {t("version")} {item.latestVersion} {t("isNewerThisPinStaysOnVersion")} {item.version}.
                    </Text>
                  </InlineRow>
                ) : undefined}
              />
            );
          })}
        </Rows>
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
