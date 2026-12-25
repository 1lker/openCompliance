import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../../api";
import { isAuthError, type ApiError } from "../../shared/apiError";
import { TITLE_MAX } from "../../shared/limits";
import { createRequestId } from "../../shared/requestId";
import { RecordChangedError, saveOverRead, type SavedField } from "../../shared/savedChanges";
import { withRequestTimeout } from "../../shared/timeouts";
import { DateField, toDateValue } from "../../ui/DateField";
import { DateText } from "../../ui/DateText";
import { useActionToast } from "../../ui/feedback";
import { formatCount } from "../../ui/format";
import { FieldPair, FormSection } from "../../ui/forms/FormSection";
import { SavedChangesNotice } from "../../ui/forms/SavedChangesNotice";
import { useMissingInput, type MissingInput } from "../../ui/forms/useMissingInput";
import { useNewerRecord } from "../../ui/forms/useNewerRecord";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { characterCount } from "../catalog";
import { formatInlineCount } from "../labels";
import { OpenChoice, OpenFacts } from "./Choice";
import { assessments, EMPTY_FUNCTION, functionToSave, impacts, isAssessed, REASONS_MAX, RECOVERY_HOURS_MAX } from "./facts";
import { doraRegisterKey } from "./queries";
import { functionsOf, readDoraRegister, saveDoraFunctions, type DoraFunction, type DoraFunctions } from "./transport";

const same = (left: DoraFunction | undefined, right: DoraFunction | undefined) => JSON.stringify(left) === JSON.stringify(right);

/** One function of the financial entity; without a `number` a new one. */
export function FunctionDrawer({ access, functions, number, onAccessChange, onClose }: {
  access: WorkspaceAccess;
  functions: DoraFunctions;
  number: number | null;
  onAccessChange: (error?: ApiError) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("dora-register");
  const { t: tVendor } = useTranslation("vendors");
  const client = useQueryClient();
  const toast = useActionToast();
  // As the form opened it: a background read must not make a save write over a change unseen.
  const [read, setRead] = useState(functions);
  const find = ({ items }: DoraFunctions) => number === null ? undefined : items.find((item) => item.number === number);
  const saved = find(read);
  const [initial] = useState(saved ?? EMPTY_FUNCTION);
  const [draft, setDraft] = useState(initial);
  const request = useRef(createRequestId("dora-function"));
  const change = (next: Partial<DoraFunction>) => {
    request.current = createRequestId("dora-function");
    setDraft((last) => ({ ...last, ...next }));
  };
  const none = tVendor("noneRecorded");
  const hours = (value: number | null | undefined) => value == null ? none : formatCount(value);
  const fields: SavedField<DoraFunction>[] = [
    { key: "name", label: t("functionName"), show: ({ name }) => <bdi>{name}</bdi> },
    { key: "isSupport", label: t("supportFunctionOnly"), show: ({ isSupport }) => t(isSupport ? "yes" : "no") },
    { key: "activity", label: t("fact.function_activity"), show: ({ activity }) => activity ? <bdi>{activity}</bdi> : none },
    { key: "criticality", label: t("fact.function_criticality"), show: ({ criticality }) => criticality ? t(`assessments.${criticality}`) : none },
    { key: "assessedOn", label: t("fact.function_assessed"), show: ({ assessedOn }) => assessedOn ? <DateText value={assessedOn} /> : none },
    { key: "reasons", label: t("reasons"), show: ({ reasons }) => reasons ?? none, isWhole: true },
    { key: "recoveryTimeHours", label: t("fact.recovery_time"), show: (row) => hours(row.recoveryTimeHours) },
    { key: "recoveryPointHours", label: t("fact.recovery_point"), show: (row) => hours(row.recoveryPointHours) },
    { key: "impact", label: t("fact.function_impact"), show: ({ impact }) => impact ? t(`impacts.${impact}`) : none },
  ];
  const save = useMutation({
    mutationFn: () => saveOverRead({
      opened: read,
      save: (list) => {
        const row = functionToSave(draft);
        const isKnown = find(list) !== undefined;
        const items = isKnown ? list.items.map((item) => item.number === number ? row : item) : [...list.items, { ...row, number: null }];
        return saveDoraFunctions(access, { expectedRevision: list.revision, requestId: request.current, items });
      },
      reload: async () => functionsOf(await readDoraRegister(access, withRequestTimeout())),
      changesForm: (list) => !same(find(list), find(read)),
    }),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: doraRegisterKey(access), exact: true });
      toast.done(t("functionSaved"));
      onClose();
    },
    onError: (failure) => {
      if (failure instanceof RecordChangedError) setRead(failure.saved as DoraFunctions);
      else if (isAuthError(failure)) onAccessChange(failure);
    },
  });
  // A colleague removed the function while the form was open.
  const isGone = number !== null && !saved;
  const error = !save.isError ? undefined
    : isGone ? tVendor("records.gone")
      : save.error instanceof RecordChangedError ? undefined : tVendor("writeFailed");
  const newer = useNewerRecord<DoraFunction>({
    record: saved && read, valuesOf: () => saved ?? initial, draft, fields, apply: change, isBusy: save.isPending, hasError: !!error, resend: submit,
  });
  function submit() {
    newer.onSave();
    save.mutate();
  }
  const limit = (count: number) => tVendor("characterLimit", { number: formatInlineCount(count) });
  const length = (value: string | null | undefined) => characterCount(value?.trim() ?? "");
  const sent = functionToSave(draft);
  // The server compares the assessment with the current UTC day.
  const today = new Date().toISOString().slice(0, 10);
  const isTaken = read.items.some((item) => item.number !== number && item.name === sent.name && item.isSupport === sent.isSupport
    && (item.activity ?? null) === (sent.activity ?? null));
  const missing: MissingInput<"name" | "activity" | "assessedOn" | "reasons"> | null = !length(draft.name) ? ["name", tVendor("records.required")]
    : length(draft.name) > TITLE_MAX ? ["name", limit(TITLE_MAX)]
      : isTaken ? ["name", t("functionTaken")]
        : length(sent.activity) > TITLE_MAX ? ["activity", limit(TITLE_MAX)]
          : sent.assessedOn && sent.assessedOn > today ? ["assessedOn", tVendor("records.future")]
            : length(sent.reasons) > REASONS_MAX ? ["reasons", limit(REASONS_MAX)] : null;
  const { showMissing, missingStatus } = useMissingInput(missing);
  const isDirty = !same(draft, saved ?? initial);
  const isDisabled = save.isPending;
  const recovery = (key: "recoveryTimeHours" | "recoveryPointHours", label: string) => (
    <NumberInput label={label} units={t("hours")} value={draft[key]} min={0} max={RECOVERY_HOURS_MAX} isIntegerOnly hasClear
      isDisabled={isDisabled} onChange={(value) => change({ [key]: value })} />
  );
  const title = t(number === null ? "addFunction" : "editFunction");
  return (
    <FormDrawer title={title} cancelLabel={tVendor("cancel")} submitLabel={number === null ? title : tVendor("records.save")}
      isSubmitting={isDisabled} isDirty={isDirty} disabledReason={number !== null && !isDirty && !isGone ? tVendor("changeRequired") : undefined}
      onMissing={showMissing} error={error} onSubmit={submit} onClose={onClose}>
      {newer.changes.length > 0 && <SavedChangesNotice changes={newer.changes} />}
      <FormSection>
        <TextInput label={t("functionName")} value={draft.name} isDisabled={isDisabled} status={missingStatus("name")}
          onChange={(name) => change({ name })} />
        <CheckboxInput label={t("supportFunctionOnly")} value={draft.isSupport} isDisabled={isDisabled}
          onChange={(isSupport) => change({ isSupport })} />
        <OpenFacts>
          {!draft.isSupport && (
            <TextInput label={t("fact.function_activity")} value={draft.activity ?? ""} isDisabled={isDisabled}
              status={missingStatus("activity")} onChange={(activity) => change({ activity: activity || null })} />
          )}
        </OpenFacts>
      </FormSection>
      <OpenFacts>
        <FormSection title={t("criticality")}>
          <OpenChoice label={t("fact.function_criticality")} description={t("criticalHint")} value={draft.criticality} isDisabled={isDisabled}
            options={assessments.map((value) => ({ value, label: t(`assessments.${value}`) }))}
            onChange={(criticality) => change({ criticality })} />
          {isAssessed(draft) && (
            <>
              <DateField label={t("fact.function_assessed")} isDisabled={isDisabled} value={toDateValue(draft.assessedOn ?? "")}
                status={missingStatus("assessedOn")} onChange={(date) => change({ assessedOn: date ?? null })} />
              <TextArea label={t("reasons")} value={draft.reasons ?? ""} rows={3} isOptional isDisabled={isDisabled} status={missingStatus("reasons")}
                onChange={(reasons) => change({ reasons: reasons || null })} />
            </>
          )}
        </FormSection>
        <FormSection title={t("interruption")} description={t("hoursHint")} isDescriptionShown>
          <FieldPair>
            {recovery("recoveryTimeHours", t("fact.recovery_time"))}
            {recovery("recoveryPointHours", t("fact.recovery_point"))}
          </FieldPair>
          <OpenChoice label={t("fact.function_impact")} value={draft.impact} isDisabled={isDisabled}
            options={impacts.map((value) => ({ value, label: t(`impacts.${value}`) }))} onChange={(impact) => change({ impact })} />
        </FormSection>
      </OpenFacts>
    </FormDrawer>
  );
}
