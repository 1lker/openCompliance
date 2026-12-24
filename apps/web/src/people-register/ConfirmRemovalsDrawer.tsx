import type { ISODateString } from "@astryxdesign/core/Calendar";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { inlineCount } from "../i18n/people";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { REFERENCE_MAX } from "./constants";
import { confirmRemoval, type OffboardingItem, type OffboardingRecord } from "./offboardingTransport";
import { rememberLeaver } from "./queries";
import { todayUtc } from "./today";

/**
 * Confirms by hand that a leaver's access was removed from several systems at once, with one day and one reference.
 * Each system keeps its own confirmation on record, so a wrong one is withdrawn alone. No system starts selected.
 */
export default function ConfirmRemovalsDrawer({ access, record, items, itemName, onClose, onFailure }: {
  access: WorkspaceAccess;
  record: OffboardingRecord;
  /** The systems whose removal nothing proves yet. */
  items: OffboardingItem[];
  itemName: (item: OffboardingItem) => string;
  onClose: () => void;
  /** The words of a refusal, or undefined when the form closes with it. */
  onFailure: (failure: unknown) => string | undefined;
}) {
  const { t } = useTranslation("people");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [selected, setSelected] = useState<string[]>([]);
  const [removedOn, setRemovedOn] = useState<ISODateString | undefined>(todayUtc());
  const [reference, setReference] = useState("");
  const [error, setError] = useState("");
  const chosen = items.filter((item) => selected.includes(item.key));
  const isAll = chosen.length === items.length;
  const confirm = useMutation({
    mutationFn: async () => {
      // One after another: each answer is the whole record, and the ones before a refusal stay confirmed.
      for (const item of chosen) {
        rememberLeaver(queryClient, access, await confirmRemoval(access, record.id,
          { itemKey: item.key, removedOn: removedOn ?? todayUtc(), reference: reference.trim(), documentIds: [] },
          withRequestTimeout()));
      }
      return chosen.length;
    },
    onSuccess: (count) => {
      toast.done(t("leaverPeek.removalsConfirmed", { count, value: inlineCount(count) }));
      onClose();
    },
    onError: (failure) => setError(onFailure(failure) ?? ""),
  });
  const { showMissing, missingStatus } = useMissingInput(
    chosen.length === 0 ? ["systems", t("leaverPeek.chooseSystems")]
      : !removedOn ? ["day", t("leaverPeek.enterTheDayAccessWasRemoved")]
        : !reference.trim() ? ["reference", t("leaverPeek.referenceRequired")]
          : reference.trim().length > REFERENCE_MAX ? ["reference", t("leaverPeek.keepTheReferenceTo300Characters")] : null, record.id);
  return (
    <FormDrawer
      title={t("leaverPeek.confirmSeveral")}
      subtitle={record.person.displayName}
      onClose={onClose}
      onSubmit={() => confirm.mutate()}
      submitLabel={chosen.length > 1 ? t("leaverPeek.confirmRemovals", { value: inlineCount(chosen.length) }) : t("leaverPeek.confirmRemoval")}
      isSubmitting={confirm.isPending}
      isDirty={Boolean(chosen.length || reference.trim())}
      onMissing={showMissing}
      error={error || undefined}
    >
      <DateField
        label={t("leaverPeek.removedOn")}
        value={removedOn}
        onChange={setRemovedOn}
        isDisabled={confirm.isPending}
        status={missingStatus("day") ?? (removedOn && removedOn < record.leftOn
          ? { type: "warning", message: t("leaverPeek.beforeLastDay", { date: formatDate(record.leftOn) }) } : undefined)}
      />
      <TextInput
        label={t("leaverPeek.reference")}
        labelTooltip={t("leaverPeek.referenceHint")}
        placeholder={t("leaverPeek.forExampleIT1042")}
        value={reference}
        onChange={setReference}
        isDisabled={confirm.isPending}
        status={missingStatus("reference")}
      />
      <CheckboxInput
        label={t("leaverPeek.allSystems", { value: inlineCount(items.length) })}
        value={isAll ? true : chosen.length > 0 ? "indeterminate" : false}
        onChange={() => setSelected(isAll ? [] : items.map((item) => item.key))}
        isDisabled={confirm.isPending}
      />
      <CheckboxList
        label={t("leaverPeek.systems")}
        value={selected}
        onChange={setSelected}
        isDisabled={confirm.isPending}
        status={missingStatus("systems")}
      >
        {items.map((item) => <CheckboxListItem key={item.key} value={item.key} label={itemName(item)} />)}
      </CheckboxList>
    </FormDrawer>
  );
}
