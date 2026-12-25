import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount, formatInlineDate, translate } from "../i18n/policiesRisksChecks";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { evidenceHref } from "../overview-workflow/workflowState";
import { MemberPerson } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { Actions, ContentStack, Facts, InlineFacts, InlineRow, ListRow, PageFailure, Region, Rows, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { ExceptionStateText, expiryLabel } from "../ui/status/ExceptionStateText";
import { WrittenText } from "../ui/WrittenText";
import { reachesSection } from "../workspace-session/capabilities";
import { decidedAsLabel, singleOperatorText } from "./approvalMark";
import { CoveredBy, CoveredRuns, PartlyAccepted, ResourceNames } from "./ExceptionCoverage";
import ExceptionDecisionForm from "./ExceptionDecisionForm";
import ExceptionForm from "./ExceptionForm";
import { asksForProposal, renewalTarget } from "./route";
import { exceptionReasons, type CheckException, type ExceptionResponse, type FailingResource, type LaterPass, type VerifiedRetest } from "./transport";
import { useCheckException } from "./useCheckException";
import { useEarlierExceptions } from "./useEarlierExceptions";
import VerifiedRetestPicker from "./VerifiedRetestPicker";
import { ActionLink } from "../ui/layout/ActionLink";

function ExceptionRecord({ proposal, failing, placement }: {
  proposal: CheckException;
  /** The resources this run failed on. */
  failing: readonly FailingResource[];
  placement: "peek" | "page";
}) {
  const { t } = useTranslation("policies-risks-checks");
  const { decision, withdrawal } = proposal;
  const expiry = expiryLabel(proposal.state);
  const accepted = proposal.acceptedResources;
  const acceptedIds = new Set(accepted?.map((resource) => resource.id));
  const stillFailing = accepted ? failing.filter((resource) => !acceptedIds.has(resource.id)) : [];
  return (
    <ContentStack>
      <Facts placement={placement}>
        <MetadataListItem label={t("exceptions.owner")}><MemberPerson person={proposal.owner} /></MetadataListItem>
        <MetadataListItem label={t("exceptions.proposedBy")}>
          <TightStack>
            <MemberPerson person={proposal.proposedBy} inline />
            <Text type="supporting" color="secondary"><DateText value={proposal.proposedAt} withTime /></Text>
          </TightStack>
        </MetadataListItem>
        {expiry && <MetadataListItem label={expiry}><DateText value={proposal.expiresAt} withTime /></MetadataListItem>}
        {withdrawal && (
          <MetadataListItem label={t("exceptions.withdrawnBy")}>
            <TightStack>
              <MemberPerson person={withdrawal.withdrawnBy} inline />
              <Text type="supporting" color="secondary"><DateText value={withdrawal.withdrawnAt} withTime /></Text>
            </TightStack>
          </MetadataListItem>
        )}
        {accepted && (
          <MetadataListItem label={t("exceptions.accepts")}><ResourceNames resources={accepted} /></MetadataListItem>
        )}
        {stillFailing.length > 0 && (
          <MetadataListItem label={t("exceptions.stillFailing")}><ResourceNames resources={stillFailing} /></MetadataListItem>
        )}
        {proposal.riskTitle && (
          <MetadataListItem label={t("exceptions.acceptedRisk")}><Text>{proposal.riskTitle}</Text></MetadataListItem>
        )}
        {proposal.compensatingControl && (
          <MetadataListItem label={t("exceptions.compensatingControl")}>
            <TightStack>
              <Text>{proposal.compensatingControl.controlTitle}</Text>
              <Text type="supporting" color="secondary">{t("exceptions.controlRevision", { revision: formatInlineCount(proposal.compensatingControl.controlRevision) })}</Text>
            </TightStack>
          </MetadataListItem>
        )}
      </Facts>
      {proposal.reasonCode && (
        <TightStack>
          <Text type="label">{t("exceptions.reason")}</Text>
          <Text as="p">{exceptionReasons[proposal.reasonCode].label}</Text>
        </TightStack>
      )}
      <TightStack>
        <Text type="label">{t("exceptions.proposalRationale")}</Text>
        <WrittenText as="p">{proposal.reason}</WrittenText>
      </TightStack>
      {decision && (
        <>
          <Facts placement={placement}>
            {proposal.state !== decision.decision && (
              <MetadataListItem label={t("exceptions.recordedDecision")}>{t(decision.decision === "approved" ? "exceptions.approved" : "exceptions.rejected")}</MetadataListItem>
            )}
            <MetadataListItem label={t("exceptions.decidedBy")}>
              <TightStack>
                <MemberPerson person={decision.decidedBy} secondary={decidedAsLabel(decision.decidedAs)} inline />
                <Text type="supporting" color="secondary"><DateText value={decision.decidedAt} withTime /></Text>
              </TightStack>
            </MetadataListItem>
          </Facts>
          {decision.singleOperator && <Text as="p" color="secondary">{singleOperatorText(proposal)}</Text>}
          <TightStack>
            <Text type="label">{t("exceptions.decisionRationale")}</Text>
            <WrittenText as="p">{decision.reason}</WrittenText>
          </TightStack>
        </>
      )}
    </ContentStack>
  );
}

/**
 * The earlier exceptions of the check, newest first: what this one renews. `earlier` is the newest
 * page and `nextBefore` pages through the older ones. A rejected exception, and one that can no
 * longer be decided, has no expiry; the latter says so. A pending one shows the date it asks for.
 * `proposeTarget` (given when the viewer may propose) is the one a new proposal replaces, whose
 * note points to the check's own propose action.
 */
function RenewalChain({ checkId, earlier, nextBefore, proposeTarget, onAccessError }: {
  checkId: string;
  earlier: CheckException[];
  nextBefore: string | null;
  proposeTarget?: string;
  onAccessError: (failure: ApiError) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const headingId = useId();
  const more = useEarlierExceptions(checkId, nextBefore, onAccessError);
  const items = [...earlier, ...more.older];
  if (items.length === 0) return null;
  return (
    <ContentStack as="section" aria-labelledby={headingId}>
      <Text type="label" id={headingId}>{t("exceptions.earlier")}</Text>
      <Rows aria-labelledby={headingId}>
        {items.map((item) => {
          const expiry = item.state === "expired" ? null : expiryLabel(item.state);
          const metaTitle = [
            t("exceptions.proposedDate", { date: formatInlineDate(item.proposedAt) }),
            expiry ? t("exceptions.expiryWithLabel", { label: expiry, date: formatInlineDate(item.expiresAt) }) : null,
            item.withdrawal ? t("exceptions.withdrawnDate", { date: formatInlineDate(item.withdrawal.withdrawnAt) }) : null,
            item.riskTitle ? t("exceptions.riskTitle", { title: item.riskTitle }) : null,
          ].filter(Boolean).join(", ");
          const hasBody = Boolean(item.reasonCode || item.decision?.singleOperator || item.state === "undecidable");
          return (
            <ListRow
              key={item.id}
              title={<ExceptionStateText state={item.state} proposedAt={item.proposedAt} expiresAt={item.expiresAt} />}
              meta={(
                <InlineFacts
                  items={[
                    <Trans key="proposed" ns="policies-risks-checks" i18nKey="exceptions.proposedOn" components={{ date: <DateText value={item.proposedAt} /> }} />,
                    expiry ? <Fragment key="expiry">{expiry} <DateText value={item.expiresAt} withTime="whenSet" /></Fragment> : null,
                    item.withdrawal ? (
                      <Trans key="withdrawn" ns="policies-risks-checks" i18nKey="exceptions.withdrawnOn" components={{ date: <DateText value={item.withdrawal.withdrawnAt} /> }} />
                    ) : null,
                    item.riskTitle ? t("exceptions.riskTitle", { title: item.riskTitle }) : null,
                  ]}
                />
              )}
              metaTitle={metaTitle}
              body={hasBody ? (
                <TightStack>
                  {item.reasonCode && <Text type="supporting" color="secondary">{exceptionReasons[item.reasonCode].label}</Text>}
                  {item.decision?.singleOperator && <Text type="supporting" color="secondary">{t("exceptions.noIndependentApprover")}</Text>}
                  {item.state === "undecidable" && (
                    <Text color="secondary">
                      {item.id === proposeTarget ? t("exceptions.proposeAgain") : t("exceptions.undecidable")}
                    </Text>
                  )}
                </TightStack>
              ) : undefined}
            />
          );
        })}
      </Rows>
      {more.failed && (
        <PageFailure
          kind="load"
          title={t("exceptions.earlierFailed")}
          onRetry={more.load}
        />
      )}
      {more.hasMore && !more.failed && (
        <Actions stretchBelow="narrow"><Button label={t("exceptions.showEarlier")} variant="secondary" isLoading={more.loading} onClick={more.load} /></Actions>
      )}
    </ContentStack>
  );
}

/** The subject's newest exception, proposed on another run and waiting for a decision. */
function PendingElsewhere({ pending, canProposeLater }: { pending: CheckException; canProposeLater: boolean }) {
  const { t } = useTranslation("policies-risks-checks");
  const headingId = useId();
  return (
    <ContentStack as="section" aria-labelledby={headingId}>
      <Text type="label" id={headingId}>{t("exceptions.waiting")}</Text>
      <Text as="p">
        {t(canProposeLater ? "exceptions.pendingCanPropose" : "exceptions.pending")}
      </Text>
      <InlineRow>
        <ExceptionStateText state={pending.state} proposedAt={pending.proposedAt} expiresAt={pending.expiresAt} />
        <DueText date={pending.expiresAt} state="none" prefix={expiryLabel(pending.state) ?? undefined} isExact />
      </InlineRow>
      {pending.reasonCode && (
        <TightStack>
          <Text type="label">{t("exceptions.reason")}</Text>
          <Text as="p">{exceptionReasons[pending.reasonCode].label}</Text>
        </TightStack>
      )}
      {pending.checkId && <ActionLink isFlush href={evidenceHref(pending.checkId)} label={t("exceptions.openException")} />}
    </ContentStack>
  );
}

/** That the test has passed since the failure the exception was decided on, with the run that shows it. */
function PassedSince({ pass, ends }: { pass: LaterPass; ends: boolean }) {
  return (
    <TightStack>
      <Text as="p">
        <Trans ns="policies-risks-checks" i18nKey={ends ? "exceptions.passedEnds" : "exceptions.passedSince"}
          components={{ date: <DateText value={pass.checkedAt} withTime /> }} />
      </Text>
      <ActionLink isFlush href={evidenceHref(pass.checkId)} label={translate("exceptions.openPass")} />
    </TightStack>
  );
}

function RetestSummary({ retest, placement }: { retest: VerifiedRetest; placement: "peek" | "page" }) {
  const { t } = useTranslation("policies-risks-checks");
  const headingId = useId();
  return (
    <ContentStack as="section" aria-labelledby={headingId}>
      <Text type="label" id={headingId}>{t("exceptions.verifiedRetest")}</Text>
      <Facts placement={placement}>
        <MetadataListItem label={t("exceptions.observed")}><DateText value={retest.observedAt} withTime /></MetadataListItem>
        <MetadataListItem label={t("exceptions.verifiedBy")}>
          <TightStack>
            {retest.verifiedByMemberId
              ? <MemberPerson person={retest.verifiedBy} inline />
              : <Text>{t("exceptions.passingRun")}</Text>}
            <Text type="supporting" color="secondary"><DateText value={retest.verifiedAt} withTime /></Text>
          </TightStack>
        </MetadataListItem>
        <MetadataListItem label={t("exceptions.linkedBy")}>
          <TightStack>
            <MemberPerson person={retest.linkedBy} inline />
            <Text type="supporting" color="secondary"><DateText value={retest.linkedAt} withTime /></Text>
          </TightStack>
        </MetadataListItem>
      </Facts>
      <Facts placement={placement}>
        <MetadataListItem label={t("exceptions.remediation")}><Identifier value={retest.remediationId} label={t("exceptions.remediationId")} /></MetadataListItem>
        <MetadataListItem label={t("exceptions.proofCheck")}><Identifier value={retest.proofCheckId} label={t("exceptions.proofCheckId")} /></MetadataListItem>
        {retest.proofRunId && (
          <MetadataListItem label={t("exceptions.scheduledRun")}><Identifier value={retest.proofRunId} label={t("exceptions.scheduledRunId")} /></MetadataListItem>
        )}
        <MetadataListItem label={t("exceptions.fingerprint")}>
          <Identifier value={retest.proofEvidenceRevisionDigest} label={t("exceptions.fingerprintId")} />
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );
}

export default function ExceptionGovernance({
  access, checkId, checkTitle, digest, historical = false, factsPlacement = "peek", level = 3,
  expectedExceptionId, initial, revalidateSession, onCheckUnavailable, onSaveRefused, onRead, reloadEvidence,
}: {
  access: WorkspaceAccess;
  checkId: string;
  checkTitle?: string;
  digest: string;
  historical?: boolean;
  factsPlacement?: "peek" | "page";
  level?: 2 | 3;
  expectedExceptionId?: string;
  initial?: ExceptionResponse;
  revalidateSession: (error?: ApiError, signal?: AbortSignal) => Promise<boolean>;
  onCheckUnavailable: () => void;
  /** Hands a save's 401 or 403 to the session, so an open drawer keeps what was typed. */
  onSaveRefused?: (error: ApiError) => void;
  /** Gets the exception each time it is read, for what the page says of it elsewhere. */
  onRead?: (data: ExceptionResponse) => void;
  reloadEvidence: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const { workspaceId, memberId, role, presets, capabilities } = access;
  const followsUp = reachesSection(access, "proposeException") && reachesSection(access, "linkRetest");
  const scope = useMemo(() => ({
    access: { workspaceId, memberId, role, presets, capabilities }, checkId, digest, expectedExceptionId, followsUp,
  }), [workspaceId, memberId, role, presets, capabilities, checkId, digest, expectedExceptionId, followsUp]);
  const vm = useCheckException(scope, revalidateSession, onCheckUnavailable, historical, initial, onSaveRefused);
  const proposal = vm.data?.exception;
  useEffect(() => {
    if (vm.data) onRead?.(vm.data);
  }, [onRead, vm.data]);
  const [mode, setMode] = useState<"proposal" | "decision" | "retest">("proposal");
  const canEdit = vm.canPropose || vm.canWithdraw || vm.canDecide || vm.canLinkRetest;
  const showingForm = vm.formOpen && (mode === "retest" ? vm.canLinkRetest : mode === "decision" ? vm.canDecide : vm.canPropose);
  const renewing = vm.canPropose && vm.renewsExceptionId !== undefined;
  const deepLinked = useRef(false);
  const headingId = useId();
  const opened = useRef(false);
  const opener = useRef<HTMLButtonElement>(null);
  const menuOpener = useRef<HTMLButtonElement>(null);
  const lastOpener = useRef<"button" | "menu">("button");
  const conflictAction = useRef<HTMLButtonElement>(null);
  function open(next: typeof mode, source: "button" | "menu" = "button") {
    lastOpener.current = source;
    setMode(next);
    vm.openForm();
  }
  type HeadingAction = {
    id: "decision" | "proposal" | "retest" | "withdraw";
    label: string;
    destructive?: boolean;
    onClick: (source: "button" | "menu") => void;
  };
  const headingActions: HeadingAction[] = [
    ...(vm.canDecide ? [{
      id: "decision" as const,
      label: t("exceptions.recordDecision"),
      onClick: (source: "button" | "menu") => open("decision", source),
    }] : []),
    ...(vm.canPropose ? [{
      id: "proposal" as const,
      label: renewing ? t("exceptions.renew") : t("exceptions.propose"),
      onClick: (source: "button" | "menu") => open("proposal", source),
    }] : []),
    ...(vm.canLinkRetest ? [{
      id: "retest" as const,
      label: t("exceptions.chooseRetest"),
      onClick: (source: "button" | "menu") => open("retest", source),
    }] : []),
    ...(vm.canWithdraw ? [{
      id: "withdraw" as const,
      label: t("exceptions.withdraw"),
      destructive: true,
      onClick: (source: "button" | "menu") => {
        lastOpener.current = source;
        vm.openWithdraw();
      },
    }] : []),
  ];
  // Keep at most one visible action and never render a 1-item menu or a visible destructive action beside others.
  const visibleAction = headingActions.length === 1 || headingActions.length >= 3 ? headingActions[0] : undefined;
  const overflowActions = headingActions.length === 2
    ? headingActions
    : headingActions.length >= 3
      ? headingActions.slice(1)
      : [];
  const menuItems = overflowActions.flatMap((action, index) => [
    ...(action.destructive && index > 0 ? [{ type: "divider" as const }] : []),
    {
      id: action.id,
      label: action.label,
      ...(action.destructive ? { variant: "destructive" as const } : {}),
      onClick: () => action.onClick("menu"),
    },
  ]);

  // A link from Needs attention (`renew=<exception>`) opens the renewal of that exception once it is renewable, and
  // one from a test (`propose=<check>`) opens a new proposal once the member may propose one. When the check's own
  // exception is due for renewal that proposal is the renewal; when a proposal is pending or another exception covers
  // the check, nothing opens and the page shows that state instead.
  useEffect(() => {
    if (deepLinked.current || historical || !vm.canPropose || vm.formOpen) return;
    const search = window.location.search;
    const asked = renewing ? renewalTarget(search) === vm.renewsExceptionId || asksForProposal(search, checkId) : asksForProposal(search, checkId);
    if (!asked) return;
    deepLinked.current = true;
    open("proposal");
  });

  useLayoutEffect(() => {
    const wasOpen = opened.current;
    opened.current = Boolean(showingForm);
    if (wasOpen && !showingForm) {
      const trigger = lastOpener.current === "menu" ? menuOpener : opener;
      return focusAfterClosingModals(
        () => conflictAction.current ?? trigger.current ?? opener.current ?? document.getElementById(headingId),
      );
    }
  }, [headingId, showingForm]);

  // A linked retest already names its passing run, and a decision that never accepted the failure has nothing to end.
  const passedSince = proposal && !proposal.verifiedRetest && ["pending", "approved", "expired"].includes(proposal.state)
    ? vm.data?.laterPass
    : undefined;

  const regionActions = canEdit && visibleAction ? (
    <Button
      ref={opener}
      label={visibleAction.label}
      variant="secondary"
      isDisabled={vm.saving || vm.withdrawing}
      onClick={() => visibleAction.onClick("button")}
    />
  ) : undefined;

  return (
    <Region
      title={historical && proposal?.state !== "pending" ? t("exceptions.historical") : t("exceptions.governance")}
      level={level}
      headingId={headingId}
      isFocusTarget
      aria-busy={vm.status === "loading"}
      actions={regionActions}
      menu={canEdit && menuItems.length > 0 ? (
        <MoreMenu
          ref={menuOpener}
          label={t("exceptions.moreActions")}
          alignment="end"
          isDisabled={vm.saving || vm.withdrawing}
          items={menuItems}
        />
      ) : undefined}
    >
      {proposal && <ExceptionStateText state={proposal.state} proposedAt={proposal.proposedAt} expiresAt={proposal.expiresAt} />}
      {vm.status === "loading" && <RegionSkeleton label={t("exceptions.loading")} rows={2} />}
      {vm.status === "error" && (
        <PageFailure
          kind="load"
          title={t("exceptions.loadFailed")}
          onRetry={() => void vm.reload()}
        />
      )}
      {vm.status === "unavailable" && (
        <PageFailure
          kind="refresh"
          announcement="alert"
          title={t("exceptions.accessUnavailable")}
          action={(
            <Button label={t("exceptions.retry")} variant="secondary"
              isDisabled={vm.rechecking} onClick={() => void vm.reload()} />
          )}
        />
      )}
      {vm.conflict && (
        <Banner status="warning" role="alert"
          title={vm.conflict === "revision" ? t("exceptions.evidenceChanged") : t("exceptions.proposalChanged")}
          endContent={<Button ref={conflictAction} variant="secondary"
            label={vm.conflict === "revision" ? t("exceptions.reloadRevision") : t("exceptions.reloadException")}
            isDisabled={vm.status === "loading"} onClick={vm.conflict === "revision" ? reloadEvidence : () => void vm.reload()} />} />
      )}
      {historical && proposal && !passedSince && (
        <ActionLink isFlush href={evidenceHref(checkId)}
          label={t(proposal.state === "pending" && reachesSection(access, "decideException")
            ? "exceptions.decideOnCheck" : "exceptions.openCheck")} />
      )}
      {passedSince && <PassedSince pass={passedSince} ends={proposal?.state === "approved"} />}
      {proposal?.state === "undecidable" && <Text as="p" color="secondary">{t("exceptions.undecidable")}</Text>}
      {proposal && <ExceptionRecord proposal={proposal} failing={vm.data?.failingResources ?? []} placement={factsPlacement} />}
      {proposal?.verifiedRetest && <RetestSummary retest={proposal.verifiedRetest} placement={factsPlacement} />}
      {vm.data?.coveredBy && !proposal && <CoveredBy covering={vm.data.coveredBy} />}
      {vm.data?.partlyAccepted && !vm.data.coveredBy && proposal?.state !== "approved" && (
        <PartlyAccepted partly={vm.data.partlyAccepted} failing={vm.data.failingResources} />
      )}
      {vm.pendingElsewhere && <PendingElsewhere pending={vm.pendingElsewhere} canProposeLater={followsUp} />}
      {vm.status === "ready" && !proposal && !vm.data?.coveredBy && !vm.data?.partlyAccepted && !vm.pendingElsewhere && (
        <Text as="p" color="secondary">{historical || vm.data?.eligible
          ? t("exceptions.none")
          : t("exceptions.revisionUnavailable")}</Text>
      )}
      {proposal?.decision?.decision === "approved" && <CoveredRuns checkId={checkId} exceptionId={proposal.id} />}
      {vm.data && (
        <RenewalChain key={`${checkId}:${vm.data.earlierNextBefore}`} checkId={checkId} nextBefore={vm.data.earlierNextBefore}
          earlier={vm.data.earlier.filter((item) =>
            item.id !== vm.data?.coveredBy?.exceptionId && item.id !== vm.pendingElsewhere?.id)}
          proposeTarget={vm.canPropose ? vm.replacedByProposal : undefined} onAccessError={vm.ownerAccessError} />
      )}
      <ConfirmDialog
        isOpen={vm.withdrawOpen}
        onClose={vm.closeWithdraw}
        title={t("exceptions.withdrawTitle")}
        description={t("exceptions.withdrawHint")}
        error={vm.withdrawError || undefined}
        actionLabel={vm.withdrawError ? t("exceptions.retry") : t("exceptions.withdraw")}
        actionVariant="primary"
        cancelLabel={t("exceptions.cancel")}
        isBusy={vm.withdrawing}
        onConfirm={() => void vm.withdraw()}
      />
      <OverlayPresence value={showingForm && mode === "retest" && proposal ? proposal : null}>
        {(activeProposal) => (
          <VerifiedRetestPicker access={access} checkId={checkId} busy={vm.saving} error={vm.error}
            onAccessError={vm.ownerAccessError} onCancel={vm.closeForm}
            onLink={(remediation) => void vm.save({ kind: "retest", exception: activeProposal, remediation })} />
        )}
      </OverlayPresence>
      <OverlayPresence value={showingForm && mode === "decision" && proposal ? proposal : null}>
        {(activeProposal) => (
          <ExceptionDecisionForm proposal={activeProposal} checkTitle={checkTitle} notIndependent={vm.notIndependent}
            busy={vm.saving} error={vm.error} approverError={vm.approverError}
            save={(draft) => void vm.save(draft)} cancel={vm.closeForm} />
        )}
      </OverlayPresence>
      <OverlayPresence value={showingForm && mode === "proposal"}>
        <ExceptionForm access={access} checkTitle={checkTitle} renewsExceptionId={vm.renewsExceptionId}
          failingResources={vm.data?.failingResources} acceptedBefore={vm.renewsAccepted}
          latestExpiresAt={vm.data?.latestExpiresAt} maximumMonths={vm.data?.maximumMonths} busy={vm.saving} error={vm.error}
          expiryError={vm.expiryError} onOwnerAccessError={vm.ownerAccessError} save={(draft) => void vm.save(draft)} cancel={vm.closeForm} />
      </OverlayPresence>
    </Region>
  );
}
