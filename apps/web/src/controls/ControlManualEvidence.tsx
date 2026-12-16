import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import {
  EmptyState,
  Facts,
  InlineFacts,
  ListRow,
  MachineText,
  PageFailure,
  RecordPages,
  Region,
  Rows,
  TightStack,
} from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { changesControl } from "../workspace-session/capabilities";
import { EvidenceAcceptanceText, EvidenceFile } from "./ManualEvidenceDetails";
import ManualEvidenceForm from "./ManualEvidenceForm";
import type { ManualEvidence } from "./manualEvidenceTransport";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import type { Control } from "./transport";
import { useControlManualEvidence } from "./useControlManualEvidence";

export default function ControlManualEvidence({
  access,
  control,
  needsReload,
  openRecordSignal = 0,
  hideWhenEmpty = false,
  onAccessError,
  onStaleControl,
  onReloadControl,
  onEvidenceChange,
}: {
  access: WorkspaceAccess;
  control: Control;
  needsReload: boolean;
  openRecordSignal?: number;
  hideWhenEmpty?: boolean;
  onAccessError: (failure: unknown) => boolean;
  onStaleControl: () => void;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
  onEvidenceChange?: () => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const vm = useControlManualEvidence(access, control, needsReload, onAccessError, onStaleControl, onReloadControl, onEvidenceChange);
  const recordButton = useRef<HTMLButtonElement>(null);
  const reloadButton = useRef<HTMLButtonElement>(null);
  const wasEditing = useRef(false);
  const handledOpen = useRef(openRecordSignal);
  const [inspected, setInspected] = useState<ManualEvidence | null>(null);
  const canChange = !control.retirement && changesControl(access, control);

  const formVisible = !needsReload && canChange && vm.formOpen;
  const needsReloadRef = useRef(needsReload);
  needsReloadRef.current = needsReload;

  useEffect(() => {
    if (openRecordSignal > handledOpen.current && canChange && !needsReload) {
      handledOpen.current = openRecordSignal;
      vm.openForm();
    }
  }, [openRecordSignal, canChange, needsReload, vm]);

  useLayoutEffect(() => {
    const wasOpen = wasEditing.current;
    wasEditing.current = formVisible;
    if (wasOpen && !formVisible) {
      return focusAfterClosingModals(() => (needsReloadRef.current ? reloadButton.current : recordButton.current));
    }
  }, [formVisible]);

  const overlays = (
    <>
      <OverlayPresence value={formVisible}>
        <ManualEvidenceForm
          subtitle={t("itemWithRevision", { value: control.title, second: control.revision })}
          busy={vm.busy}
          error={vm.error}
          onRecord={vm.record}
          onCancel={vm.closeForm}
        />
      </OverlayPresence>
      <OverlayPresence value={inspected}>
        {(item) => (
          <InfoDrawer
            title={item.title}
            subtitle={control.title}
            isOpen
            onClose={() => setInspected(null)}
          >
            <Facts placement="peek" aria-label={t("manualEvidenceDetails")}>
              <MetadataListItem label={t("submittedBy")}>
                <MemberPerson person={item.submittedBy} inline />
              </MetadataListItem>
              <MetadataListItem label={t("evidenceDate")}>
                <DateText value={item.evidenceOn} />
              </MetadataListItem>
              {item.coversFrom && item.coversTo && (
                <MetadataListItem label={t("covers")}>
                  <DateText value={item.coversFrom} /> – <DateText value={item.coversTo} />
                </MetadataListItem>
              )}
              {item.validUntil && (
                <MetadataListItem label={t("validUntil")}>
                  <DateText value={item.validUntil} />
                </MetadataListItem>
              )}
              <MetadataListItem label={t("uploaded")}>
                <DateText value={item.recordedAt} withTime />
              </MetadataListItem>
              <MetadataListItem label={t("controlRevision")}>{t("revisionNumber", { value: item.controlRevision })}</MetadataListItem>
              <MetadataListItem label={t("documentReference")}>
                <MachineText>
                  <BreakAtSeparators value={item.documentReference} />
                </MachineText>
              </MetadataListItem>
              {item.documentDigest && (
                <MetadataListItem label={t("sha256")}>
                  <Identifier value={item.documentDigest} label={t("sha256Hash")} />
                </MetadataListItem>
              )}
              {item.document && (
                <>
                  <MetadataListItem label={t("storedFile")}>
                    <EvidenceFile file={item.document} canDownload />
                  </MetadataListItem>
                  <MetadataListItem label={t("contentType")}>
                    <MachineText as="span">{item.document.contentType}</MachineText>
                  </MetadataListItem>
                  <MetadataListItem label={t("storedFileSHA256")}>
                    <Identifier value={item.document.digest} label={t("storedFileSHA256Hash")} />
                  </MetadataListItem>
                </>
              )}
            </Facts>
            {item.acceptance && (
              <PeekBlock title={t("review")}>
                <EvidenceAcceptanceText acceptance={item.acceptance} />
              </PeekBlock>
            )}
          </InfoDrawer>
        )}
      </OverlayPresence>
    </>
  );

  if (hideWhenEmpty && !needsReload && !vm.listError && (!vm.page || vm.page.evidence.length === 0)) {
    return overlays;
  }

  return (
    <Region
      title={t("manualEvidence")}
      level={sectionLevel}
      headingId="manual-evidence-heading"
      actions={!needsReload && canChange && !hideWhenEmpty ? (
        <Button ref={recordButton} label={t("recordManualEvidence")} variant="secondary" onClick={vm.openForm} />
      ) : undefined}
    >
      {overlays}
      {needsReload && (
        <Banner
          status="warning"
          role="alert"
          title={t("theControlRevisionChanged")}
          description={vm.error || t("reloadTheCurrentRevisionThenEnterTheEvidence")}
          endContent={
            <Button ref={reloadButton} label={t("reloadControlRevision")} variant="secondary"
              isLoading={vm.busy} onClick={() => void vm.reload()} />
          }
        />
      )}
      {vm.listBusy && !vm.page && (
        <RegionSkeleton label={t("loadingManualEvidence")} rows={2} />
      )}
      {vm.listError && (
        <PageFailure
          kind="load"
          title={t("couldNotLoadManualEvidence")}
          onRetry={vm.list.retry}
        />
      )}
      {vm.page?.evidence.length ? (
        <Rows aria-label={t("manualEvidenceRecords")}>
          {vm.page.evidence.map((item) => {
            const submitterName = item.submittedBy?.displayName ?? t("unknownMember");
            const metaText = [
              submitterName,
              t("evidenceDate1", { value: formatDate(item.evidenceOn) }),
              ...(item.coversFrom && item.coversTo
                ? [t("covers12", { value: formatDate(item.coversFrom), second: formatDate(item.coversTo) })]
                : []),
              ...(item.validUntil ? [t("validUntil1", { value: formatDate(item.validUntil) })] : []),
            ].join(", ");
            return (
              <ListRow
                key={item.id}
                title={<Text as="span">{item.title}</Text>}
                meta={(
                  <InlineFacts
                    items={[
                      submitterName,
                      <>{t("evidenceDate")} <DateText value={item.evidenceOn} /></>,
                      item.coversFrom && item.coversTo && (
                        <>{t("covers")} <DateText value={item.coversFrom} /> – <DateText value={item.coversTo} /></>
                      ),
                      item.validUntil && <>{t("validUntil")} <DateText value={item.validUntil} /></>,
                    ]}
                  />
                )}
                metaTitle={metaText}
                activateHint={t("inspectDetails")}
                onActivate={() => setInspected(item)}
                body={(
                  <TightStack>
                    <EvidenceFile file={item.document} canDownload />
                    {item.acceptance && <EvidenceAcceptanceText acceptance={item.acceptance} />}
                  </TightStack>
                )}
              />
            );
          })}
        </Rows>
      ) : vm.page && (
        <EmptyState
          headingLevel={subsectionLevel}
          variant="first-use"
          placement="region"
          hint={t("referenceAFileKeptOutsideOpenCompliance")}
        >
          {t("noManualEvidenceRecorded")}
        </EmptyState>
      )}
      <RecordPages label={t("manualEvidencePages")} page={vm.list.page} hasMore={vm.list.hasMore}
        pageSize={REGISTER_PAGE_SIZE} itemCount={vm.page?.evidence.length ?? 0}
        isDisabled={vm.listBusy} onChange={vm.list.goTo}
        failure={vm.list.failedPage !== null && vm.list.failedPage > 1
          ? { title: t("couldNotLoadMoreManualEvidence"), onRetry: vm.list.retry, isRetrying: vm.listBusy }
          : undefined} />
    </Region>
  );
}
