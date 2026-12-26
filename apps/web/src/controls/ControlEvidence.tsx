import { Trans, useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { testTitle } from "../i18n/testTitles";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { EmptyState, InlineFacts, PageFailure, RecordPages, Region, TightStack } from "../ui/layout";
import { ProofList, ProofRow } from "../ui/layout/ProofRows";
import { checkReading } from "./useControlProof";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { changesControl } from "../workspace-session/capabilities";
import { CheckLinkDrawer } from "./CheckLinkDrawer";
import type { CheckSummary, EvidenceLink } from "./evidenceTransport";
import { newerResultFact } from "./NewerResult";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import PinnedEvidenceReceiptReader from "./PinnedEvidenceReceiptReader";
import type { Control } from "./transport";
import { UnlinkEvidenceDialog, unlinkItem } from "./UnlinkEvidenceDialog";
import { LINKED_CHECKS_HEADING_ID } from "./useControlProof";
import { useControlEvidence } from "./useControlEvidence";
import { usePinnedEvidenceReceipt } from "./usePinnedEvidenceReceipt";

/** "Linked result: …" for a result that no longer counts itself. One that was not applicable is never replaced. */
const LINKED_RESULT_KEYS = {
  passed: "linkedResultPassed",
  failed: "linkedResultFailed",
  insufficient_evidence: "linkedResultInsufficient",
  not_applicable: "linkedResultPassed",
} as const;

/**
 * The later results a link's row names beside its state: the run it counts with where that run said something else, and
 * the newest one where that is another run.
 */
function newerFacts({ result, counted, newerResult }: EvidenceLink) {
  if (!counted) return [newerResultFact(result, newerResult)].filter(Boolean);
  return [
    newerResultFact(counted.result, { result: counted.runResult, checkedAt: counted.checkedAt }),
    newerResult?.checkedAt !== counted.checkedAt && newerResultFact(null, newerResult),
  ].filter(Boolean);
}

export default function ControlEvidence({
  access,
  control,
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
  const narrow = useIsNarrow();
  const vm = useControlEvidence(access, control, onAccessError, onReloadControl, onEvidenceChange, refreshToken);
  const receipt = usePinnedEvidenceReceipt(access, control.id, onAccessError);
  const canChange = !control.retirement && changesControl(access, control);
  const handledOpen = useRef(openLinkSignal);
  const [unlinking, setUnlinking] = useState<EvidenceLink | null>(null);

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
          search={vm.search}
          onSearch={vm.searchChecks}
          onLoadOlder={(cursor) => void vm.choose(cursor, vm.search)}
          onRetryChoices={() => void vm.choose(null, vm.search)}
          onBack={vm.back}
          onConfirm={() => void vm.attach()}
          onChooseAgain={() => void vm.choose(null, vm.search)}
          onReloadControl={() => void vm.reloadControl()}
          onClose={vm.close}
        />
      </OverlayPresence>
      <OverlayPresence value={unlinking}>
        {(link) => (
          <UnlinkEvidenceDialog
            access={access}
            controlId={control.id}
            evidence={{ kind: "check", id: link.id, title: testTitle(link.checkTitle) }}
            onAccessError={onAccessError}
            onClose={() => setUnlinking(null)}
            onUnlinked={() => {
              setUnlinking(null);
              void vm.loadLinks();
              onEvidenceChange?.();
            }}
          />
        )}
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
      headingId={LINKED_CHECKS_HEADING_ID}
      isFocusTarget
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
        <ProofList label={t("evidenceLinkedToThisControl")}>
          {vm.page.links.map((link) => {
            const counted = link.counted;
            const reading = checkReading(counted?.result ?? link.result);
            const newer = newerFacts(link);
            return <ProofRow
              key={link.id}
              tone={reading.tone}
              // On a phone the state stands under the facts, so the later result follows it there.
              state={narrow && newer.length > 0 ? <TightStack>{reading.state}{...newer}</TightStack> : reading.state}
              title={testTitle(link.checkTitle)}
              detail={(
                <InlineFacts
                  items={[
                    // A run that said something else than the link counts with stands as the newer result.
                    (!counted || counted.runResult === counted.result)
                      && <>{t("checked")} <DateText value={(counted ?? link).checkedAt} withTime /></>,
                    counted && (
                      <Trans ns="controls-frameworks" i18nKey={LINKED_RESULT_KEYS[link.result]}
                        components={{ date: <DateText value={link.checkedAt} withTime /> }} />
                    ),
                    link.controlRevision < latestControlRevision
                      && t("revision1Current2", { value: link.controlRevision, second: latestControlRevision }),
                    link.selfReported && t("selfReported"),
                    ...(narrow ? [] : newer),
                  ]}
                />
              )}
              openHint={t("inspectReceipt")}
              onOpen={() => void receipt.openReceipt(link)}
              menu={canChange ? (
                <MoreMenu label={t("moreActionsFor1", { value: testTitle(link.checkTitle) })} items={[unlinkItem(t("unlinkEvidence"), () => setUnlinking(link))]} />
              ) : undefined}
            />;
          })}
        </ProofList>
      ) : vm.page && (
        <EmptyState
          headingLevel={subsectionLevel}
          variant="first-use"
          placement="region"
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
