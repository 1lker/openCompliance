import { useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { TITLE_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { InlineFacts, ListRow, Rows } from "../ui/layout";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { personFact } from "../ui/Person";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { MAX_DUE_OFFSET_DAYS } from "./constants";
import {
  addStep,
  archiveStep,
  assignStep,
  saveRecordedStep,
  stepName,
  type NewHireRecordedStep,
  type NewHireSteps,
  type NewHireTeamStep,
} from "./newHiresTransport";
import { rememberNewHires } from "./queries";
import { todayUtc } from "./today";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { closeAfterRefusal } from "../ui/overlay/formAuthGuard";

type Opened = { kind: "add" } | { kind: "recorded"; step: NewHireRecordedStep }
  | { kind: "assign" | "archive"; step: NewHireTeamStep };

/** Screening and device have an owner and a due day; policies and trainings are the person's own and carry theirs. */
function hasOwner(step: NewHireRecordedStep): boolean {
  return step.kind === "screening" || step.kind === "device";
}

function dueText(days: number): string {
  return days === 0 ? translate("newHires.dueOnStart") : translate("newHires.dueAfter", { count: days, value: inlineCount(days) });
}

function isDays(days: number): boolean {
  return days >= 0 && days <= MAX_DUE_OFFSET_DAYS;
}

/**
 * DESIGN.md pattern 4 (settings in a side panel): what every new hire's checklist asks for. The steps the product reads
 * from its own records, each tracked or not, and the team's own steps with an owner and a due day counted from the
 * start date. Every change applies at once.
 */
export default function NewHireStepsDrawer({ access, isOpen, steps, onClose, onScopeError }: {
  access: WorkspaceAccess;
  isOpen: boolean;
  steps: NewHireSteps | undefined;
  onClose: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("people");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [opened, setOpened] = useState<Opened | null>(null);
  const [name, setName] = useState("");
  const [tracked, setTracked] = useState(true);
  const [ownerMemberId, setOwner] = useState("");
  const [offset, setOffset] = useState("0");
  const [required, setRequired] = useState(true);
  const [appliesFrom, setAppliesFrom] = useState<ISODateString | undefined>();
  const [isDirty, setDirty] = useState(false);
  const dueOffsetDays = /^\d{1,3}$/.test(offset.trim()) ? Number(offset) : NaN;
  const team = steps?.teamSteps.filter((step) => !step.archivedAt) ?? [];

  const save = useMutation({
    mutationFn: ({ work }: { work: (signal: AbortSignal) => Promise<NewHireSteps>; done: string; failed: string }) =>
      work(withRequestTimeout(new AbortController().signal)),
    onSuccess: (saved, { done }) => {
      rememberNewHires(queryClient, access, { steps: saved });
      toast.done(done);
      setOpened(null);
    },
    onError: (failure) => {
      if (!(failure instanceof ControlScopeError) && !isAuthError(failure)) return;
      onScopeError(failure);
      closeAfterRefusal(failure, () => setOpened(null));
    },
  });
  const code = apiErrorCode(save.error);
  const error = !save.error ? undefined
    : code === "new_hire_step_name_taken" ? t("newHires.stepNameTaken")
      : code === "new_hire_step_limit" ? t("newHires.stepLimit") : save.variables?.failed;
  const start = (next: Opened) => {
    save.reset();
    setDirty(false);
    setName("");
    setRequired(true);
    setAppliesFrom(todayUtc());
    setTracked(next.kind === "recorded" ? next.step.tracked : true);
    setOwner(next.kind === "recorded" || next.kind === "assign" ? next.step.owner?.id ?? "" : "");
    setOffset(String(next.kind === "recorded" ? next.step.dueOffsetDays ?? 0 : 0));
    setOpened(next);
  };
  const close = () => { if (!save.isPending) setOpened(null); };
  const change = <T,>(set: (value: T) => void) => (value: T) => { set(value); setDirty(true); };
  const isAdding = opened?.kind === "add";
  const { showMissing, missingStatus } = useMissingInput(
    isAdding && !name.trim() ? ["name", t("offboardingSetupDrawer.enterAName")]
      : isAdding && name.trim().length > TITLE_MAX ? ["name", t("offboardingSetupDrawer.nameLimit", { value: inlineCount(TITLE_MAX) })]
        : (isAdding || opened?.kind === "assign") && !ownerMemberId ? ["owner", t("offboardingSetupDrawer.chooseAnOwner")]
          : (isAdding || (opened?.kind === "recorded" && hasOwner(opened.step))) && !isDays(dueOffsetDays)
            ? ["days", t("offboardingSetupDrawer.enter0To365Days")]
            : isAdding && !appliesFrom ? ["appliesFrom", t("newHires.enterFirstDay")] : null,
    opened,
  );
  const ownerPicker = (step: { owner: NewHireTeamStep["owner"] | null } | null, isRequired: boolean) => (
    <PersonPicker access={access} role="operator" capability="program_management" reach="workspace"
      label={t("offboardingSetupDrawer.owner")} status={missingStatus("owner")} value={ownerMemberId} onChange={change(setOwner)} onAuthFailure={onScopeError}
      knownPeople={step?.owner ? [step.owner] : undefined} isRequired={isRequired} isOptional={!isRequired} isDisabled={save.isPending} />
  );
  const daysField = (
    <TextInput label={t("newHires.daysAfterStart")} status={missingStatus("days")} labelTooltip={t("newHires.daysAfterStartHint")} inputMode="numeric"
      value={offset} onChange={change(setOffset)} isDisabled={save.isPending} />
  );

  return (
    <>
      <InfoDrawer title={t("newHires.steps")} isOpen={isOpen && opened === null} isBusy={save.isPending} onClose={onClose}>
        <PeekBlock title={t("newHires.recordedSteps")}>
          <Rows aria-label={t("newHires.recordedSteps")}>
            {steps?.recordedSteps.map((step) => (
              <ListRow
                key={step.kind}
                title={stepName(step)}
                wrapMeta
                onActivate={() => start({ kind: "recorded", step })}
                activateHint={t("offboardingSetupDrawer.change")}
                meta={<InlineFacts items={step.tracked ? [
                  t("newHires.tracked"),
                  hasOwner(step) && step.dueOffsetDays !== null ? dueText(step.dueOffsetDays) : t("newHires.ownDueDates"),
                  step.owner && (step.ownerEligible
                    ? t("offboardingSetupDrawer.ownedBy", { person: personFact(step.owner) })
                    : t("offboardingSetupDrawer.ownerNoLongerEligible")),
                  step.available ? null : hasOwner(step) ? t("newHires.byHand") : t("newHires.evidence.not_set_up"),
                ] : [step.isDefault ? t(`newHires.startsWith.${step.kind as "policies"}`) : t("newHires.notTracked")]} />}
                menu={<MoreMenu alignment="end" label={t("offboardingSetupDrawer.actions", { name: stepName(step) })}
                  items={[{ label: t("offboardingSetupDrawer.change"), onClick: () => start({ kind: "recorded", step }) }]} />}
                keepsMenuSlot
              />
            ))}
          </Rows>
        </PeekBlock>
        <PeekBlock
          title={t("newHires.teamSteps", { value: inlineCount(team.length) })}
          actions={<Button label={t("newHires.addStep")} variant="secondary" onClick={() => start({ kind: "add" })} />}
        >
          {team.length === 0 ? (
            <Text color="secondary">{t("newHires.teamStepsHint")}</Text>
          ) : (
            <Rows aria-label={t("newHires.teamStepsLabel")}>
              {team.map((step) => (
                <ListRow
                  key={step.id}
                  title={<bdi>{step.name}</bdi>}
                  wrapMeta
                  meta={<InlineFacts items={[
                    dueText(step.dueOffsetDays),
                    step.ownerEligible ? t("offboardingSetupDrawer.ownedBy", { person: personFact(step.owner) })
                      : t("offboardingSetupDrawer.ownerNoLongerEligible"),
                    step.evidenceRequired ? t("offboardingSetupDrawer.evidenceRequired") : t("offboardingSetupDrawer.evidenceOptional"),
                  ]} />}
                  menu={<MoreMenu alignment="end" label={t("offboardingSetupDrawer.actions", { name: step.name })} items={[
                    { label: t("newHires.changeOwner"), onClick: () => start({ kind: "assign", step }) },
                    { label: t("offboardingSetupDrawer.archive"), onClick: () => start({ kind: "archive", step }) },
                  ]} />}
                  keepsMenuSlot
                />
              ))}
            </Rows>
          )}
        </PeekBlock>
      </InfoDrawer>

      <OverlayPresence value={opened?.kind === "recorded" ? opened.step : null}>
        {(step) => (
          <FormDrawer
            title={stepName(step)}
            isDirty={isDirty}
            onClose={close}
            onSubmit={() => save.mutate({
              work: (signal) => saveRecordedStep(access, step.kind, hasOwner(step)
                ? { tracked, ownerMemberId: ownerMemberId || null, dueOffsetDays } : { tracked }, signal),
              done: t("newHires.stepSaved"),
              failed: t("newHires.couldNotSaveStep"),
            })}
            submitLabel={t("newHires.saveStep")}
            isSubmitting={save.isPending}
            onMissing={showMissing}
            error={error}
          >
            <CheckboxInput label={t("newHires.trackStep")} description={step.tracked && !tracked ? t("newHires.trackOffHint") : t(`newHires.trackHint.${step.kind as "policies"}`)}
              value={tracked} onChange={change((next: boolean) => {
                setTracked(next);
                // The day count leaves with tracking, so one that can't be saved goes back to the saved one.
                if (!next && !isDays(dueOffsetDays)) setOffset(String(step.dueOffsetDays ?? 0));
              })} isDisabled={save.isPending} />
            {hasOwner(step) && tracked && <>{ownerPicker(step, false)}{daysField}</>}
          </FormDrawer>
        )}
      </OverlayPresence>

      <OverlayPresence value={opened?.kind === "add" ? true : null}>
        <FormDrawer
          title={t("newHires.addStep")}
          isDirty={isDirty}
          onClose={close}
          onSubmit={() => save.mutate({
            work: (signal) => addStep(access,
              { name: name.trim(), ownerMemberId, dueOffsetDays, evidenceRequired: required, appliesFrom }, signal),
            done: t("newHires.stepAdded"),
            failed: t("newHires.couldNotAddStep"),
          })}
          submitLabel={t("newHires.addStep")}
          isSubmitting={save.isPending}
          onMissing={showMissing}
          error={error}
        >
          <TextInput label={t("offboardingSetupDrawer.name")} status={missingStatus("name")} placeholder={t("newHires.stepExample")}
            value={name} onChange={change(setName)} isDisabled={save.isPending} />
          {ownerPicker(null, true)}
          {daysField}
          <DateField label={t("newHires.appliesFrom")} status={missingStatus("appliesFrom")} labelTooltip={t("newHires.appliesFromHint")} value={appliesFrom}
            onChange={change(setAppliesFrom)} isDisabled={save.isPending} />
          <CheckboxInput label={t("offboardingSetupDrawer.requireEvidence")}
            description={t("offboardingSetupDrawer.requireATicketLinkOrOtherReference")}
            value={required} onChange={change(setRequired)} isDisabled={save.isPending} />
        </FormDrawer>
      </OverlayPresence>

      <OverlayPresence value={opened?.kind === "assign" ? opened.step as NewHireTeamStep : null}>
        {(step) => (
          <FormDialog
            title={t("newHires.changeOwner")}
            subtitle={step.name}
            onClose={close}
            onSubmit={() => save.mutate({
              work: (signal) => assignStep(access, step.id, ownerMemberId, signal),
              done: t("newHires.stepSaved"),
              failed: t("newHires.couldNotSaveStep"),
            })}
            submitLabel={t("newHires.saveStep")}
            isSubmitting={save.isPending}
            onMissing={showMissing}
            error={error}
          >
            {ownerPicker(step, true)}
          </FormDialog>
        )}
      </OverlayPresence>

      <OverlayPresence value={opened?.kind === "archive" ? opened.step as NewHireTeamStep : null}>
        {(step) => (
          <ConfirmDialog
            title={t("offboardingSetupDrawer.archiveName", { name: step.name })}
            description={t("newHires.archiveHint")}
            actionLabel={t("newHires.archiveStep")}
            isBusy={save.isPending}
            error={error}
            onClose={close}
            onConfirm={() => save.mutate({
              work: (signal) => archiveStep(access, step.id, signal),
              done: t("newHires.stepArchived"),
              failed: t("newHires.couldNotArchiveStep"),
            })}
          />
        )}
      </OverlayPresence>
    </>
  );
}
