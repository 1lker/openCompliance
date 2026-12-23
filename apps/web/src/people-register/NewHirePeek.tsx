import { useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Fragment, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { engagementHref } from "../audit-engagements/helpers";
import { ControlScopeError } from "../controls/transport";
import { documentSearch } from "../evidence-documents/route";
import { acceptedFiles, formatBytes } from "../evidence-documents/transport";
import { hrefForViewSearch } from "../routes/paths";
import { apiErrorCode, isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Facts, InlineFacts, ListRow, PageFailure, Rows } from "../ui/layout";
import { ConfirmDialog, ReasonDialog } from "../ui/overlay/Dialogs";
import { formatDate } from "../ui/format";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { personFact } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { SetupStepMark } from "../ui/status/SetupStageText";
import { DISMISS_REASON_MAX, REFERENCE_MAX } from "./constants";
import {
  confirmStep,
  dismissNewHire,
  hasStarted,
  progressText,
  stepName,
  withdrawStep,
  type NewHireRecord,
  type NewHireStep,
} from "./newHiresTransport";
import { PeopleStatus } from "./PeopleStatus";
import { peopleKeys, rememberNewHires } from "./queries";
import { peopleHref } from "./route";
import { todayUtc } from "./today";
import { useProofDocument } from "./useProofDocument";

/** The length of `YYYY-MM-DD`, which a UTC timestamp starts with. */
const ISO_DAY_LENGTH = 10;

type Opened = { kind: "confirm" | "withdraw"; step: NewHireStep } | { kind: "dismiss" };

function isDone(step: NewHireStep): boolean {
  return step.state === "on_time" || step.state === "late" || step.state === "done";
}

/** What proves the step, or what is missing, in a few words. */
function proof(step: NewHireStep, linksDocuments: boolean): ReactNode[] {
  const { confirmation } = step;
  const counts = { done: inlineCount(step.done), total: inlineCount(step.total) };
  const counted = step.kind === "policies" ? translate("newHires.acknowledgedCount", counts)
    : step.kind === "trainings" ? translate("newHires.completedCount", counts) : null;
  switch (step.evidence) {
    case "recorded":
      return [
        counted ?? step.detail ?? translate("newHires.fromImport"),
        // The device's read says when it was seen, not when it was handed over.
        ...(step.state === "done" ? [translate("newHires.firstSeen")] : []),
      ];
    case "confirmed":
      return confirmation ? [
        translate("leaverPeek.confirmedBy", { person: personFact(confirmation.confirmedBy) }),
        // A day typed in later than it was done says when it was typed.
        ...(confirmation.confirmedAt.slice(0, ISO_DAY_LENGTH) !== confirmation.completedOn
          ? [<Fragment key="marked">{translate("newHires.markedDone")} <DateText value={confirmation.confirmedAt} /></Fragment>] : []),
        ...(confirmation.reference ? [translate("leaverPeek.referenceNumber", { reference: confirmation.reference })] : []),
        ...confirmation.documents.map((document) => (
          <Fragment key={`proof-${document.id}`}>
            {linksDocuments
              ? <Link href={hrefForViewSearch(documentSearch(document.id))} type="supporting" color="inherit">{translate("leaverPeek.proof")}</Link>
              : <>{translate("leaverPeek.proof")} <bdi>{document.title}</bdi></>}
          </Fragment>
        )),
      ] : [];
    case "partial":
      return [counted];
    case "not_recorded":
      return [counted ?? (step.kind === "screening" ? translate("newHires.noScreening")
        : step.kind === "device" ? translate("newHires.noDevice") : null)];
    case "needs_attention":
      return [step.detail, translate("newHires.deviceSettings")];
    case "nothing_assigned":
      return [step.kind === "policies" ? translate("newHires.noPolicySent") : translate("newHires.noTrainingAssigned")];
    case "removed":
      return step.removal ? [
        <Fragment key="removed">
          {translate("newHires.removedBy", { person: personFact(step.removal.removedBy) })}, <DateText value={step.removal.removedAt} />
        </Fragment>,
      ] : [];
    case "not_set_up":
      // A step somebody marks done by hand needs no record to read.
      return step.confirmable ? [] : [translate("newHires.evidence.not_set_up")];
    default:
      return [translate(`newHires.evidence.${step.evidence}`)];
  }
}

/** What was changed after it was given: dates, and an earlier or present removal from the list. Oldest first. */
function changesOf(record: NewHireRecord): { key: string; at: string; title: string; facts: ReactNode[] }[] {
  const nameOf = (key: string) => {
    const step = record.steps.find((item) => item.key === key);
    return step ? stepName(step) : key;
  };
  return [
    ...record.dateChanges.map((change, index) => ({
      key: `date-${index}`,
      at: change.changedAt,
      title: change.stepKey === null ? translate("newHires.startChanged")
        : translate("newHires.dueChanged", { item: nameOf(change.stepKey) }),
      facts: [
        translate("newHires.fromTo", { from: formatDate(change.fromDay), to: formatDate(change.toDay) }),
        change.changedBy ? personFact(change.changedBy) : translate("newHires.bySource"),
      ],
    })),
    ...record.dismissals.map((dismissal) => ({
      key: `dismissal-${dismissal.dismissedAt}`,
      at: dismissal.dismissedAt,
      title: translate("newHires.takenOff"),
      // The source of people corrected the start to one before it was connected.
      facts: dismissal.dismissedBy
        ? [<bdi key="reason">{dismissal.reason}</bdi>, personFact(dismissal.dismissedBy)]
        : [translate("newHires.startedBefore"), translate("newHires.bySource")],
    })),
  ].sort((a, b) => a.at.localeCompare(b.at));
}

/** Who is asked for the step: its owner, the person themself for policies and trainings, else nobody yet. */
function askedOf(step: NewHireStep): ReactNode {
  if (step.removal) return null;
  if (step.kind === "policies" || step.kind === "trainings") return null;
  if (!step.owner) return translate("newHires.noOwner");
  return step.ownerEligible
    ? translate("offboardingSetupDrawer.ownedBy", { person: personFact(step.owner) })
    : translate("offboardingSetupDrawer.ownerNoLongerEligible");
}

/**
 * A new hire over the New hires tab (DESIGN.md section 1.2, peek): when they started, then their whole checklist as one
 * list, what is not done first, each step with its proof or what is missing. Screening, device and the team's own
 * steps can be marked done by hand with a day, a reference and a file as proof; a wrong confirmation is withdrawn.
 * Policies and trainings are done by the person, so their rows lead to the person's record. `readOnly` is the checklist
 * as an audit sample shows it. What was changed after it was given is listed under it for both.
 */
export default function NewHirePeek({
  access, record, loading, onClose, onPrevious, onNext, hasNavigation, onScopeError, onRetry, readOnly = false,
}: {
  access: WorkspaceAccess;
  record: NewHireRecord | undefined;
  loading: boolean;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation: boolean;
  onScopeError: (failure: unknown) => void;
  /** Reads the checklist again after a read that failed; left out when they are simply not on the list. */
  onRetry?: () => void;
  readOnly?: boolean;
}) {
  const { t } = useTranslation("people");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [opened, setOpened] = useState<Opened | null>(null);
  const [completedOn, setCompletedOn] = useState<ISODateString | undefined>(todayUtc());
  const [reference, setReference] = useState("");
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");
  const proofFile = useProofDocument(access, { isAsking: opened?.kind === "confirm", isAllowed: !readOnly });
  const { file, limits } = proofFile;
  const fileProblem = limits && proofFile.isTooLarge
    ? t("leaverPeek.proofTooLarge", { size: formatBytes(limits.maxBytes) }) : undefined;
  const close = () => { setOpened(null); setError(""); proofFile.reset(); };
  const start = (next: Opened) => {
    setError("");
    setCompletedOn(todayUtc());
    setReference("");
    setReason("");
    proofFile.reset();
    setOpened(next);
  };

  const fail = (failure: unknown, fallback: string) => {
    if (failure instanceof ControlScopeError || isAuthError(failure)) {
      setOpened(null);
      onScopeError(failure);
      return;
    }
    const code = apiErrorCode(failure);
    setError(code === "new_hire_date_invalid" ? t("leaverPeek.invalidDate")
      : code === "new_hire_self_confirmation" ? t("newHires.ownStep")
        : code === "new_hire_own_checklist" ? t("newHires.ownChecklist")
        : code === "new_hire_already_confirmed" ? t("newHires.alreadyDone")
          : code === "document_type_not_allowed" || code === "document_too_large" ? t("leaverPeek.proofRefused")
            : isNotFoundError(failure) ? t("newHires.stepGone") : fallback);
  };

  const confirm = useMutation({
    mutationFn: async ({ record, step, signal }: { record: NewHireRecord; step: NewHireStep; signal: AbortSignal }) => {
      const documentIds = await proofFile.store(
        t("newHires.proofTitle", { person: record.person.displayName, item: stepName(step) }), signal);
      return confirmStep(access, record.id,
        { stepKey: step.key, completedOn: completedOn ?? todayUtc(), reference: reference.trim(), documentIds },
        withRequestTimeout(signal));
    },
    onSuccess: (saved) => {
      remember(saved);
      toast.done(t("newHires.stepDone"));
      close();
    },
    onError: (failure) => fail(failure, t("newHires.couldNotMarkDone")),
  });
  const withdraw = useMutation({
    mutationFn: ({ id, confirmationId }: { id: string; confirmationId: string }) =>
      withdrawStep(access, id, confirmationId, withRequestTimeout(new AbortController().signal)),
    onSuccess: (saved) => {
      remember(saved);
      toast.done(t("leaverPeek.confirmationWithdrawn"));
      close();
    },
    onError: (failure) => fail(failure, t("leaverPeek.couldNotWithdrawTheConfirmationTryAgain")),
  });
  const dismiss = useMutation({
    mutationFn: (id: string) => dismissNewHire(access, id, reason.trim(), withRequestTimeout(new AbortController().signal)),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: peopleKeys.newHires(access) });
      toast.done(t("newHires.dismissed"));
      close();
      onClose();
    },
    onError: (failure) => fail(failure, t("newHires.couldNotDismiss")),
  });
  function remember(saved: NewHireRecord) {
    rememberNewHires(queryClient, access, { record: saved });
  }

  // What is not done leads, the most urgent first, each group by due date.
  const order: Record<NewHireStep["state"], number> = { overdue: 0, open: 1, left_open: 1, late: 2, on_time: 2, done: 2, not_required: 3 };
  const steps = record ? [...record.steps].sort((a, b) => order[a.state] - order[b.state]
    || a.deadlineOn.localeCompare(b.deadlineOn)) : [];
  const changes = record ? changesOf(record) : [];

  return (
    <>
      <PeekPanel
        title={record?.person.displayName ?? t("newHires.newHire")}
        subtitle={record && ([record.person.email, record.person.department].filter(Boolean).join(" · ") || undefined)}
        isOpen={opened === null}
        wholeTimes
        onClose={onClose}
        onPrevious={onPrevious}
        onNext={onNext}
        hasNavigation={hasNavigation}
        focusKey={record?.id}
        headerEndContent={record && !readOnly && (
          <MoreMenu alignment="end" label={t("offboardingSetupDrawer.actions", { name: record.person.displayName })} items={[
            { label: t("newHires.openPerson"), href: peopleHref({ q: record.person.email ?? record.person.displayName, status: "all", peek: record.person.id }) },
            { label: t("newHires.notANewHire"), onClick: () => start({ kind: "dismiss" }) },
          ]} />
        )}
      >
        {loading ? (
          <RegionSkeleton label={t("newHires.loadingOne")} rows={5} />
        ) : !record && onRetry ? (
          <PageFailure kind="load" title={t("newHires.couldNotLoadOne")} onRetry={onRetry} />
        ) : !record ? (
          <PageFailure kind="denied" title={t("newHires.missing")} description={t("leaverPeek.changeFilters")} />
        ) : (
          <>
            <Facts placement="peek" items={[
              { label: t("newHires.onboarding"), value: <PeopleStatus kind="new_hire" state={record.state} detail={progressText(record)} /> },
              { label: hasStarted(record) ? t("newHires.started") : t("newHires.starts"), value: <DateText value={record.startOn} /> },
              { label: t("leaverPeek.left"), value: record.leftOn ? <DateText value={record.leftOn} /> : undefined },
              { label: t("newHires.addedBy"), value: record.addedBy ? personFact(record.addedBy) : undefined },
              {
                label: t("leaverPeek.auditSample"),
                value: record.samples.length > 0 ? (
                  <InlineFacts items={record.samples.map((sample) => readOnly
                    ? <bdi key={sample.engagementId}>{sample.engagementTitle}</bdi>
                    : <Link key={sample.engagementId} href={engagementHref({ engagementId: sample.engagementId })} color="inherit"><bdi>{sample.engagementTitle}</bdi></Link>)} />
                ) : undefined,
              },
            ]} />
            <PeekBlock title={t("newHires.checklist")}>
              {steps.length === 0 ? (
                <Text color="secondary">{t("newHires.noStepsHint")}</Text>
              ) : (
                <Rows aria-label={t("newHires.checklist")}>
                  {steps.map((step) => {
                    const name = stepName(step);
                    const done = isDone(step);
                    const canConfirm = !readOnly && step.confirmable;
                    return (
                      <ListRow
                        key={step.key}
                        leading={<SetupStepMark state={done ? "done" : step.evidence === "partial" ? "in_progress" : "not_started"} />}
                        title={<bdi>{name}</bdi>}
                        status={<PeopleStatus kind="new_hire_step" state={step.state} />}
                        wrapMeta
                        meta={<InlineFacts items={done
                          ? proof(step, !readOnly)
                          : [(step.state !== "not_required" || step.removal) && <Fragment key="due">{t("leaverPeek.due")} <DateText value={step.deadlineOn} /></Fragment>, askedOf(step), ...proof(step, !readOnly)]} />}
                        date={step.completedOn ? <DateText value={step.completedOn} /> : undefined}
                        {...(canConfirm
                          ? { onActivate: () => start({ kind: "confirm", step }), activateHint: t("newHires.markDone") }
                          : {})}
                        menu={canConfirm
                          ? <MoreMenu alignment="end" label={t("offboardingSetupDrawer.actions", { name })}
                            items={[{ label: t("newHires.markDone"), onClick: () => start({ kind: "confirm", step }) }]} />
                          : !readOnly && step.confirmation
                            ? <MoreMenu alignment="end" label={t("offboardingSetupDrawer.actions", { name })}
                              items={[{ label: t("leaverPeek.withdrawConfirmation"), onClick: () => start({ kind: "withdraw", step }) }]} />
                            : undefined}
                        keepsMenuSlot={!readOnly}
                      />
                    );
                  })}
                </Rows>
              )}
            </PeekBlock>
            {changes.length > 0 && (
              <PeekBlock title={t("newHires.changes")}>
                <Rows aria-label={t("newHires.changes")}>
                  {changes.map((change) => (
                    <ListRow key={change.key} title={<bdi>{change.title}</bdi>} wrapMeta
                      meta={<InlineFacts items={change.facts} />} date={<DateText value={change.at} />} />
                  ))}
                </Rows>
              </PeekBlock>
            )}
          </>
        )}
      </PeekPanel>

      <OverlayPresence value={opened?.kind === "confirm" ? opened.step : null}>
        {(step) => (
          <FormDrawer
            title={t("newHires.markDone")}
            subtitle={t("leaverPeek.confirmTitle", { person: record?.person.displayName ?? "", item: stepName(step) })}
            onClose={close}
            onSubmit={() => record && confirm.mutate({ record, step, signal: new AbortController().signal })}
            submitLabel={t("newHires.markDone")}
            isSubmitting={confirm.isPending}
            isDirty={Boolean(reference.trim() || file)}
            disabledReason={!completedOn ? t("leaverPeek.enterTheCompletionDate")
              : step.evidenceRequired && !reference.trim() ? t("leaverPeek.referenceRequired")
                : reference.trim().length > REFERENCE_MAX ? t("leaverPeek.keepTheReferenceTo300Characters")
                  : fileProblem ? t("leaverPeek.chooseASmallerFile") : undefined}
            error={error || undefined}
          >
            <DateField label={t("leaverPeek.completedOn")} value={completedOn} onChange={setCompletedOn} isDisabled={confirm.isPending} />
            <TextInput
              label={step.evidenceRequired ? t("leaverPeek.reference") : t("leaverPeek.referenceOptional")}
              labelTooltip={t("newHires.referenceHint")}
              placeholder={t("leaverPeek.forExampleIT1042")}
              value={reference}
              onChange={setReference}
              isDisabled={confirm.isPending}
            />
            {limits && (
              <FileInput
                label={t("leaverPeek.proofOptional")}
                labelTooltip={t("newHires.proofHint", { size: formatBytes(limits.maxBytes) })}
                value={file}
                onChange={(next) => proofFile.setFile(Array.isArray(next) ? next[0] ?? null : next)}
                accept={acceptedFiles(limits)}
                status={fileProblem ? { type: "error", message: fileProblem } : undefined}
                isDisabled={confirm.isPending}
              />
            )}
          </FormDrawer>
        )}
      </OverlayPresence>

      <OverlayPresence value={opened?.kind === "withdraw" ? opened.step : null}>
        {(step) => (
          <ConfirmDialog
            title={t("leaverPeek.withdrawQuestion")}
            description={t("newHires.withdrawHint", { name: stepName(step) })}
            actionLabel={t("leaverPeek.withdrawConfirmation")}
            actionVariant="destructive"
            isBusy={withdraw.isPending}
            error={error || undefined}
            onClose={close}
            onConfirm={() => record && step.confirmation
              && withdraw.mutate({ id: record.id, confirmationId: step.confirmation.id })}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={opened?.kind === "dismiss" ? true : null}>
        <ReasonDialog
          title={t("newHires.dismissQuestion", { name: record?.person.displayName ?? "" })}
          consequence={t("newHires.dismissHint")}
          reasonLabel={t("newHires.dismissReason")}
          reasonPlaceholder={t("newHires.dismissReasonExample")}
          reasonValue={reason}
          onReasonChange={(next) => setReason(next.slice(0, DISMISS_REASON_MAX))}
          actionLabel={t("newHires.notANewHire")}
          actionVariant="primary"
          isSubmitting={dismiss.isPending}
          isSubmitDisabled={!reason.trim()}
          error={error || undefined}
          onClose={close}
          onSubmit={() => record && dismiss.mutate(record.id)}
        />
      </OverlayPresence>
    </>
  );
}
