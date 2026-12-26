import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../../api";
import { isAuthError, type ApiError } from "../../shared/apiError";
import { TITLE_MAX } from "../../shared/limits";
import { createRequestId } from "../../shared/requestId";
import { RecordChangedError, saveOverRead, type SavedField } from "../../shared/savedChanges";
import { withRequestTimeout } from "../../shared/timeouts";
import { useActionToast } from "../../ui/feedback";
import { formatCount } from "../../ui/format";
import { FormSection } from "../../ui/forms/FormSection";
import { SavedChangesNotice } from "../../ui/forms/SavedChangesNotice";
import { useMissingInput } from "../../ui/forms/useMissingInput";
import { useNewerRecord } from "../../ui/forms/useNewerRecord";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { characterCount } from "../catalog";
import { formatInlineCount } from "../labels";
import { AssetFields } from "./AssetFields";
import { countryChoices, countryName } from "./choices";
import { OpenChoice, OpenFacts } from "./Choice";
import { companiesOf, entityKinds, isLei, MAINTAINER, possibleParents } from "./facts";
import { PlaceChoice } from "./PlaceChoice";
import { doraRegisterKey } from "./queries";
import { readDoraRegister, saveDoraEntity, type DoraEntity, type DoraRegister } from "./transport";

type Read = { revision: number; entity: DoraEntity };

const readOf = ({ entityRevision, entity }: DoraRegister): Read => ({ revision: entityRevision, entity });
const sameEntity = (left: DoraEntity, right: DoraEntity) => JSON.stringify(left) === JSON.stringify(right);

/** The financial entity that keeps the register. */
export function EntityDrawer({ access, register, onAccessChange, onClose }: {
  access: WorkspaceAccess;
  register: DoraRegister;
  onAccessChange: (error?: ApiError) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("dora-register");
  const { t: tVendor } = useTranslation("vendors");
  const client = useQueryClient();
  const toast = useActionToast();
  // As the form opened it: a background read must not make a save write over a change unseen.
  const [read, setRead] = useState(() => readOf(register));
  const [draft, setDraft] = useState(read.entity);
  const request = useRef(createRequestId("dora-entity"));
  const change = (next: Partial<DoraEntity>) => {
    request.current = createRequestId("dora-entity");
    setDraft((last) => ({ ...last, ...next }));
  };
  const none = tVendor("noneRecorded");
  const companies = companiesOf(register, t("unnamedEntity"));
  const isGroup = companies.length > 1;
  const nameOf = (parent: number | null | undefined) => companies.find((company) => company.number === parent)?.name ?? none;
  const fields: SavedField<DoraEntity>[] = [
    { key: "name", label: t("fact.entity_name"), show: ({ name }) => name ? <bdi>{name}</bdi> : none },
    { key: "lei", label: t("fact.entity_lei"), show: ({ lei }) => lei ?? none },
    { key: "country", label: t("fact.entity_country"), show: ({ country }) => country ? countryName(country) : none },
    { key: "kind", label: t("fact.entity_kind"), show: ({ kind }) => kind ? t(`entityKinds.${kind}`) : none },
    { key: "authority", label: t("authority"), show: ({ authority }) => authority ?? none },
    { key: "place", label: t("fact.direct_parent"), show: ({ place }) => place.isUltimateParent ? t("ultimateParent") : nameOf(place.parent) },
    { key: "totalAssets", label: t("fact.total_assets"), show: ({ totalAssets }) => totalAssets == null ? none : formatCount(totalAssets) },
    { key: "currency", label: t("currency"), show: ({ currency }) => currency ?? none },
  ];
  const save = useMutation({
    mutationFn: () => saveOverRead({
      opened: read,
      save: ({ revision }) => saveDoraEntity(access, { expectedRevision: revision, requestId: request.current, entity: draft }),
      reload: async () => readOf(await readDoraRegister(access, withRequestTimeout())),
      changesForm: ({ entity }) => !sameEntity(entity, read.entity),
    }),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: doraRegisterKey(access), exact: true });
      toast.done(t("entitySaved"));
      onClose();
    },
    onError: (failure) => {
      if (failure instanceof RecordChangedError) setRead(failure.saved as Read);
      else if (isAuthError(failure)) onAccessChange(failure);
    },
  });
  const error = save.isError && !(save.error instanceof RecordChangedError) ? tVendor("writeFailed") : undefined;
  const newer = useNewerRecord<DoraEntity>({
    record: read, valuesOf: () => read.entity, draft, fields, apply: change, isBusy: save.isPending, hasError: !!error, resend: submit,
  });
  function submit() {
    newer.onSave();
    save.mutate();
  }
  const limit = tVendor("characterLimit", { number: formatInlineCount(TITLE_MAX) });
  const tooLong = (value: string | null | undefined) => characterCount(value?.trim() ?? "") > TITLE_MAX;
  const { showMissing, missingStatus } = useMissingInput<"name" | "lei" | "authority" | "currency">(
    tooLong(draft.name) ? ["name", limit] : draft.lei?.trim() && !isLei(draft.lei) ? ["lei", t("wrongLei")]
      : register.group.some(({ unit }) => unit.code === draft.lei?.trim().toUpperCase()) ? ["lei", t("codeTaken")]
      : tooLong(draft.authority) ? ["authority", limit]
        : draft.totalAssets != null && !draft.currency ? ["currency", tVendor("records.required")] : null,
  );
  const countries = useMemo(() => countryChoices(register.countries), [register.countries]);
  const isDirty = !sameEntity(draft, read.entity);
  const text = (field: "name" | "lei" | "authority", label: string, help?: { description?: string; isOptional?: boolean }) => (
    <TextInput label={label} {...help} value={draft[field] ?? ""} isDisabled={save.isPending} status={missingStatus(field)}
      onChange={(value) => change({ [field]: value || null })} />
  );
  return (
    <FormDrawer title={t("entity")} cancelLabel={tVendor("cancel")} submitLabel={tVendor("records.save")} isSubmitting={save.isPending}
      isDirty={isDirty} disabledReason={isDirty ? undefined : tVendor("changeRequired")} onMissing={showMissing} error={error}
      onSubmit={submit} onClose={onClose}>
      {newer.changes.length > 0 && <SavedChangesNotice changes={newer.changes} />}
      <OpenFacts>
        <FormSection>
          {text("name", t("fact.entity_name"))}
          {text("lei", t("fact.entity_lei"), { description: t("leiHint") })}
          <OpenChoice label={t("fact.entity_country")} value={draft.country} options={countries} hasSearch isDisabled={save.isPending}
            onChange={(country) => change({ country })} />
          <OpenChoice label={t("fact.entity_kind")} value={draft.kind} hasSearch isDisabled={save.isPending}
            options={entityKinds.map((value) => ({ value, label: t(`entityKinds.${value}`) }))} onChange={(kind) => change({ kind })} />
          {isGroup && (
            <>
              <PlaceChoice value={draft.place} parents={possibleParents(MAINTAINER, companies)} isDisabled={save.isPending}
                onChange={(place) => change({ place })} />
              <AssetFields row={draft} change={change} isDisabled={save.isPending} status={missingStatus("currency")} />
            </>
          )}
          {text("authority", t("authority"), { isOptional: true })}
        </FormSection>
      </OpenFacts>
    </FormDrawer>
  );
}
