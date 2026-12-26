import { useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, type ReactNode } from "react";
import { documentSearch } from "../evidence-documents/route";
import { hrefForViewSearch } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { InlineFacts, ListRow, Rows } from "../ui/layout";
import { personFact } from "../ui/Person";
import { SetupStepMark } from "../ui/status/SetupStageText";
import { stepName, type NewHireRecord, type NewHireStep } from "./newHiresTransport";
import { PeopleStatus } from "./PeopleStatus";
import { documentName } from "../shared/documentName";

/** The length of `YYYY-MM-DD`, which a UTC timestamp starts with. */
const ISO_DAY_LENGTH = 10;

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
              : <>{translate("leaverPeek.proof")} <bdi>{documentName(document.title)}</bdi></>}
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

/** The trainings of the step whose questions were passed, each with the version, which an auditor asks for. */
function questionsPassed(step: NewHireStep): ReactNode[] {
  return step.questionsPassed.map(({ training, questionVersion }, at) => (
    // An archived and an active training may share a title.
    <Fragment key={`questions-${at}`}>
      {translate("newHires.questionsPassed", { training, version: inlineCount(questionVersion) })}
    </Fragment>
  ));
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

/** What is not done leads, the most urgent first, each group by due date. */
const ORDER: Record<NewHireStep["state"], number> = { overdue: 0, open: 1, left_open: 1, late: 2, on_time: 2, done: 2, not_required: 3 };

/**
 * A new hire's whole checklist as one list, each step with its proof or what is missing, in their side panel and on the
 * person's own page. Without `onConfirm` and `onWithdraw` it only shows the steps; `readOnly` also leaves out the links
 * to proof, for an audit sample.
 */
export default function NewHireChecklist({ record, readOnly = false, onConfirm, onWithdraw }: {
  record: NewHireRecord;
  readOnly?: boolean;
  onConfirm?: (step: NewHireStep) => void;
  onWithdraw?: (step: NewHireStep) => void;
}) {
  const { t } = useTranslation("people");
  const steps = [...record.steps].sort((a, b) => ORDER[a.state] - ORDER[b.state] || a.deadlineOn.localeCompare(b.deadlineOn));
  if (steps.length === 0) return <Text color="secondary">{t("newHires.noStepsHint")}</Text>;
  return (
    <Rows aria-label={t("newHires.checklist")}>
      {steps.map((step) => {
        const name = stepName(step);
        const done = isDone(step);
        const confirm = !readOnly && step.confirmable && onConfirm ? () => onConfirm(step) : undefined;
        const withdraw = !readOnly && step.confirmation && onWithdraw ? () => onWithdraw(step) : undefined;
        return (
          <ListRow
            key={step.key}
            leading={<SetupStepMark state={done ? "done" : step.evidence === "partial" ? "in_progress" : "not_started"} />}
            title={<bdi>{name}</bdi>}
            status={<PeopleStatus kind="new_hire_step" state={step.state} />}
            wrapMeta
            meta={<InlineFacts items={done
              ? [...proof(step, !readOnly), ...questionsPassed(step)]
              : [(step.state !== "not_required" || step.removal) && <Fragment key="due">{t("leaverPeek.due")} <DateText value={step.deadlineOn} /></Fragment>, askedOf(step), ...proof(step, !readOnly), ...questionsPassed(step)]} />}
            date={step.completedOn ? <DateText value={step.completedOn} /> : undefined}
            {...(confirm ? { onActivate: confirm, activateHint: t("newHires.markDone") } : {})}
            menu={confirm
              ? <MoreMenu alignment="end" label={t("offboardingSetupDrawer.actions", { name })}
                items={[{ label: t("newHires.markDone"), onClick: confirm }]} />
              : withdraw
                ? <MoreMenu alignment="end" label={t("offboardingSetupDrawer.actions", { name })}
                  items={[{ label: t("leaverPeek.withdrawConfirmation"), onClick: withdraw }]} />
                : undefined}
            keepsMenuSlot={!readOnly && Boolean(onConfirm)}
          />
        );
      })}
    </Rows>
  );
}
