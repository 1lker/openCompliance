import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { SELF_REPORTED } from "../evidence/CheckSourceFacts";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { formatDateTime } from "../ui/format";
import { EmptyState, InlineFacts, ListRow, PageFailure, RecordPages, Region, Rows } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { changesControl } from "../workspace-session/capabilities";
import { CheckLinkDrawer } from "./CheckLinkDrawer";
import type { CheckSummary } from "./evidenceTransport";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import PinnedEvidenceReceiptReader from "./PinnedEvidenceReceiptReader";
import type { Control } from "./transport";
import { useControlEvidence } from "./useControlEvidence";
import { usePinnedEvidenceReceipt } from "./usePinnedEvidenceReceipt";

export default function ControlEvidence({
  access,
  control,
  currentControlRevision,
  historicControlRevision,
  refreshToken,
  openLinkSignal = 0,
  hideWhenEmpty = false,
  onAccessError,
  onReloadControl,
  onEvidenceChange,
}: {
  access: WorkspaceAccess;
  control: Control;
  currentControlRevision?: number;
  historicControlRevision?: number;
  refreshToken?: number;
  openLinkSignal?: number;
  hideWhenEmpty?: boolean;
  onAccessError: (failure: unknown) => boolean;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
  onEvidenceChange?: () => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const vm = useControlEvidence(access, control, onAccessError, onReloadControl, onEvidenceChange, refreshToken);
  const receipt = usePinnedEvidenceReceipt(access, control.id, onAccessError);
  const canChange = !control.retirement && changesControl(access, control);
  const handledOpen = useRef(openLinkSignal);

  useEffect(() => {
    if (openLinkSignal > handledOpen.current && canChange) {
      handledOpen.current = openLinkSignal;
      void vm.choose();
    }
  }, [openLinkSignal, canChange, vm]);

  const isCheckLinked = useCallback((check: CheckSummary) => (
    (vm.page?.links ?? []).some((link) =>
      link.controlRevision === control.revision
      && link.checkId === check.id
      && link.checkedAt === check.checkedAt)
  ), [vm.page?.links, control.revision]);

  const latestControlRevision = Math.max(
    currentControlRevision ?? control.revision,
    control.revision,
    ...(vm.page?.links.map((item) => item.controlRevision) ?? []),
  );

  const overlays = (
    <>
      <OverlayPresence value={vm.stage !== "closed"}>
        <CheckLinkDrawer
          isOpen
          subtitle={control.title}
          stage={vm.stage === "closed" ? "choose" : vm.stage}
          choices={vm.choices}
          preview={vm.preview}
          isCheckLinked={isCheckLinked}
          busy={vm.busy}
          loading={vm.busy}
          error={vm.error || undefined}
          onSelectCheck={(checkId) => void vm.inspect(checkId)}
          onLoadOlder={(cursor) => void vm.choose(cursor)}
          onRetryChoices={() => void vm.choose()}
          onBack={vm.back}
          onConfirm={() => void vm.attach()}
          onChooseAgain={() => void vm.choose()}
          onReloadControl={() => void vm.reloadControl()}
          onClose={vm.close}
        />
      </OverlayPresence>
      <PinnedEvidenceReceiptReader
        state={receipt.state}
        viewedControlRevision={historicControlRevision ?? control.revision}
        latestControlRevision={latestControlRevision}
        onRetry={receipt.retryReceipt}
        onClose={receipt.closeReceipt}
      />
    </>
  );

  if (hideWhenEmpty && !vm.listError && (!vm.page || vm.page.links.length === 0)) {
    return overlays;
  }

  return (
    <Region
      title={t("linkedChecks")}
      level={sectionLevel}
      headingId="linked-evidence-heading"
      actions={canChange && !hideWhenEmpty ? (
        <Button label={t("linkCheck")} variant="secondary" onClick={() => void vm.choose()} />
      ) : undefined}
    >
      {overlays}

      {vm.listBusy && !vm.page && (
        <RegionSkeleton label={t("loadingLinkedChecks")} rows={2} />
      )}
      {vm.listError && (
        <PageFailure
          kind="load"
          title={t("couldNotLoadLinkedChecks")}
          onRetry={vm.list.retry}
        />
      )}
      {vm.page?.links.length ? (
        <Rows aria-label={t("evidenceLinkedToThisControl")}>
          {vm.page.links.map((link) => {
            const metaText = [
              t("checked1", { value: formatDateTime(link.checkedAt) }),
              ...(link.controlRevision < latestControlRevision
                ? [t("revision1Current2", { value: link.controlRevision, second: latestControlRevision })]
                : []),
              ...(link.selfReported ? [SELF_REPORTED] : []),
            ].join(", ");
            return (
              <ListRow
                key={link.id}
                title={<Text as="span">{link.checkTitle}</Text>}
                status={<CheckResultBadge result={link.result} />}
                meta={(
                  <InlineFacts
                    items={[
                      <>{t("checked")} <DateText value={link.checkedAt} withTime /></>,
                      link.controlRevision < latestControlRevision
                        && t("revision1Current2", { value: link.controlRevision, second: latestControlRevision }),
                      link.selfReported && SELF_REPORTED,
                    ]}
                  />
                )}
                metaTitle={metaText}
                activateHint={t("inspectReceipt")}
                onActivate={() => void receipt.openReceipt(link)}
              />
            );
          })}
        </Rows>
      ) : vm.page && (
        <EmptyState
          headingLevel={subsectionLevel}
          variant="first-use"
          placement="region"
          hint={t("linkARetainedCheckSnapshotToPinIts")}
        >
          {t("noLinkedChecks")}
        </EmptyState>
      )}
      <RecordPages label={t("linkedCheckPages")} page={vm.list.page} hasMore={vm.list.hasMore}
        pageSize={REGISTER_PAGE_SIZE} itemCount={vm.page?.links.length ?? 0}
        isDisabled={vm.listBusy} onChange={vm.list.goTo}
        failure={vm.list.failedPage !== null && vm.list.failedPage > 1
          ? { title: t("couldNotLoadMoreLinkedChecks"), onRetry: vm.list.retry, isRetrying: vm.listBusy }
          : undefined} />
    </Region>
  );
}
