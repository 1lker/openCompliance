import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../../api";
import type { ApiError } from "../../shared/apiError";
import { TITLE_MAX } from "../../shared/limits";
import type { SavedField } from "../../shared/savedChanges";
import { formatCount } from "../../ui/format";
import { FormSection } from "../../ui/forms/FormSection";
import { SavedChangesNotice } from "../../ui/forms/SavedChangesNotice";
import { useMissingInput, type MissingInput } from "../../ui/forms/useMissingInput";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { characterCount } from "../catalog";
import { formatInlineCount } from "../labels";
import { AssetFields } from "./AssetFields";
import { OpenChoice, OpenFacts } from "./Choice";
import { countryChoices, countryName } from "./choices";
import { companiesOf, EMPTY_UNIT, entityKinds, isLei, nonFinancialKinds, possibleParents, statesAssets, unitToSave } from "./facts";
import { PlaceChoice } from "./PlaceChoice";
import { groupOf, saveDoraGroup, type DoraGroupUnit, type DoraRegister } from "./transport";
import { useListRow } from "./useListRow";

/** Another company of the group, or a branch in another country; without a `number` a new one. */
export function UnitDrawer({ access, register, number, onAccessChange, onClose }: {
  access: WorkspaceAccess;
  register: DoraRegister;
  number: number | null;
  onAccessChange: (error?: ApiError) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("dora-register");
  const { t: tVendor } = useTranslation("vendors");
  const none = tVendor("noneRecorded");
  const companies = companiesOf(register, t("unnamedEntity"));
  const nameOf = (parent: number | null | undefined) => companies.find((company) => company.number === parent)?.name ?? none;
  const fields: SavedField<DoraGroupUnit>[] = [
    { key: "name", label: t("fact.entity_name"), show: ({ name }) => <bdi>{name}</bdi> },
    { key: "code", label: t("fact.provider_code"), show: ({ code }) => code ?? none },
    { key: "country", label: t("fact.entity_country"), show: ({ country }) => country ? countryName(country) : none },
    { key: "kind", label: t("fact.group_kind"), show: ({ kind }) => kind ? t(`entityKinds.${kind}`) : none },
    { key: "place", label: t("fact.direct_parent"), show: ({ place }) => place.isUltimateParent ? t("ultimateParent") : nameOf(place.parent) },
    { key: "totalAssets", label: t("fact.total_assets"), show: ({ totalAssets }) => totalAssets == null ? none : formatCount(totalAssets) },
    { key: "currency", label: t("currency"), show: ({ currency }) => currency ?? none },
  ];
  const { draft, change, others, changes, form } = useListRow<DoraGroupUnit>({
    access, list: groupOf(register), number, empty: EMPTY_UNIT, fields, requestName: "dora-group", savedText: t("groupSaved"),
    toSave: unitToSave, listOf: groupOf, saveList: saveDoraGroup, onAccessChange, onClose,
  });
  const limit = tVendor("characterLimit", { number: formatInlineCount(TITLE_MAX) });
  const sent = unitToSave(draft);
  const code = sent.code?.toUpperCase();
  const isTaken = !!code && [register.entity.lei, ...others.map((other) => other.code)].some((other) => other?.toUpperCase() === code);
  const missing: MissingInput<"name" | "code" | "currency"> | null = !sent.name ? ["name", tVendor("records.required")]
    : characterCount(sent.name) > TITLE_MAX ? ["name", limit]
      : !sent.isBranch && sent.code && !isLei(sent.code) ? ["code", t("wrongLei")]
        : characterCount(sent.code ?? "") > TITLE_MAX ? ["code", limit]
          : isTaken ? ["code", t("codeTaken")]
            : sent.totalAssets != null && !sent.currency ? ["currency", tVendor("records.required")] : null;
  const { showMissing, missingStatus } = useMissingInput(missing);
  const countries = useMemo(() => countryChoices(register.countries), [register.countries]);
  const isDisabled = form.isSubmitting;
  const title = t(number === null ? "addUnit" : draft.isBranch ? "editBranch" : "editCompany");
  return (
    <FormDrawer {...form} title={title} submitLabel={number === null ? t(draft.isBranch ? "addBranch" : "addCompany") : tVendor("records.save")}
      onMissing={showMissing}>
      {changes.length > 0 && <SavedChangesNotice changes={changes} />}
      <FormSection>
        {number === null && (
          <Selector label={t("unitType")} value={draft.isBranch ? "branch" : "company"} isDisabled={isDisabled}
            options={[{ value: "company", label: t("company") }, { value: "branch", label: t("branch") }]}
            onChange={(type) => change({ isBranch: type === "branch", place: EMPTY_UNIT.place })} />
        )}
        <TextInput label={t("fact.entity_name")} value={draft.name} isDisabled={isDisabled} status={missingStatus("name")}
          onChange={(name) => change({ name })} />
        <OpenFacts>
          <TextInput label={t(draft.isBranch ? "fact.branch_code" : "fact.group_lei")} description={t(draft.isBranch ? "branchCodeHint" : "leiHint")}
            value={draft.code ?? ""} isDisabled={isDisabled} status={missingStatus("code")} onChange={(value) => change({ code: value || null })} />
          <OpenChoice label={t("fact.group_country")} value={draft.country} options={countries} hasSearch isDisabled={isDisabled}
            onChange={(country) => change({ country })} />
          {draft.isBranch ? (
            <OpenChoice label={t("fact.branch_office")} value={draft.place.parent == null ? null : String(draft.place.parent)} isDisabled={isDisabled}
              options={companies.map((company) => ({ value: String(company.number), label: company.name }))}
              onChange={(parent) => change({ place: { isUltimateParent: false, parent: parent === null ? null : Number(parent) } })} />
          ) : (
            <>
              <OpenChoice label={t("fact.group_kind")} value={draft.kind} hasSearch isDisabled={isDisabled}
                options={[...entityKinds, ...nonFinancialKinds].map((value) => ({ value, label: t(`entityKinds.${value}`) }))}
                onChange={(kind) => change({ kind })} />
              <PlaceChoice value={draft.place} parents={possibleParents(number, companies)} isDisabled={isDisabled} onChange={(place) => change({ place })} />
            </>
          )}
          {statesAssets(draft) && <AssetFields row={draft} change={change} isDisabled={isDisabled} status={missingStatus("currency")} />}
        </OpenFacts>
      </FormSection>
    </FormDrawer>
  );
}
