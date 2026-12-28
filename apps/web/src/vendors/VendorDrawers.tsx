import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Heading } from "@astryxdesign/core/Heading";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode, type RefObject } from "react";
import { useTranslation } from "react-i18next";
import { formatCount } from "../ui/format";
import { formatInlineCount, tierAnswer, tierQuestion } from "./labels";
import type { WorkspaceAccess } from "../api";
import { ApiError, isAuthError } from "../shared/apiError";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import {
  hasSavedChanges, mergeSavedChanges, RecordChangedError, saveOverRead, type SavedChange, type SavedField,
} from "../shared/savedChanges";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { Person } from "../ui/Person";
import { Actions, ContentStack, Facts, TightStack } from "../ui/layout";
import { ConfirmDialog, ReasonDialog } from "../ui/overlay/Dialogs";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { catalogAgreementLink, characterCount, countryName, entityCountryName, isHttpsLink } from "./catalog";
import { CatalogFacts } from "./CatalogFacts";
import {
  DocumentField,
  reviewDocumentPickerSubtitle,
  reviewDocumentPickerTitles,
  reviewDocumentUploadSubtitle,
  reviewDocumentUploadTitles,
  type ReviewDocumentKind,
} from "./DocumentField";
import { publicSignalsKey } from "./publicSignals";
import { catalogQuery, vendorKeys, vendorQuestionnaireDraftQuery, vendorReviewQuestionsQuery } from "./queries";
import {
  canReadReviewQuestions,
  countInScopeAnswers,
  hasAnyAnswer,
  type ReviewFindingDraft,
} from "./questionnaireRules";
import {
  assessVendorRisk,
  changeVendor,
  createVendor,
  dataSharedLabels,
  decisionLabels,
  dispositionLabels,
  examinedKindNouns,
  loadVendor,
  processingRoleLabels,
  reasonMessages,
  reviewFieldReasons,
  reviewIntervalLabels,
  tierLabels,
  type DataDisposition,
  type DataShared,
  type ExaminedKind,
  type ProcessingRole,
  type ReviewDecision,
  type TierRule,
  type Tiering,
  type Vendor,
  type VendorSuggestion,
  type VendorAction,
  type VendorFields,
  type VendorRiskInput,
  type VendorRiskScores,
  type VendorTier,
} from "./transport";
import { applicableTierQuestions, baselineTierOf, higherTier } from "./tierQuestions";
import { RISK_SCORES, treatmentStrategies } from "../risk-register/transport";
import { useCatalogPick } from "./useCatalogPick";
import { VendorCatalogPicker } from "./VendorCatalogPicker";
import { VendorRiskPicker } from "./VendorRiskPicker";
import {
  canUploadDocuments,
  DocumentVersionPickerFields,
  useDocumentVersionPicker,
  type DocumentPickerMode,
  type DocumentVersionChoice,
} from "../controls/DocumentVersionPicker";
import { TextLink } from "../ui/layout/TextLink";
import { shutOutOwnerNote } from "../ui/Person";
import { useMissingInput, type MissingStatus } from "../ui/forms/useMissingInput";

const isoDate = /^\d{4}-\d{2}-\d{2}$/;

/** DateInput takes only a calendar date; anything else shows an empty field. */
function dateValue(value: string | null | undefined): DateInputProps["value"] {
  return value && isoDate.test(value) ? value as DateInputProps["value"] : undefined;
}

export type VendorTask = "add" | "edit" | "tier" | "risk" | "approve" | "use" | "review" | "offboard" | "reopen";

const titleKeys: Record<VendorTask, string> = {
  add: "addVendor",
  edit: "editVendor",
  tier: "answerTierQuestions",
  risk: "assessRisk",
  approve: "approveVendor",
  use: "markInUse",
  review: "recordReview",
  offboard: "offboardVendor",
  reopen: "reopenVendor",
};

const submitKeys: Record<VendorTask, string> = {
  add: "addVendor",
  edit: "saveChanges",
  tier: "setTier",
  risk: "saveAssessment",
  approve: "approve",
  use: "markInUse",
  review: "recordReview",
  offboard: "offboard",
  reopen: "reopenVendor",
};

function options<T extends string>(labels: Record<T, string>) {
  return (Object.keys(labels) as T[]).map((value) => ({ value, label: labels[value] }));
}

function Shell({ task, subtitle, size, busy, waiting = false, error, reason, onMissing, isDirty, formRef, returnFocusFallbackRef, onClose, onSubmit, children }: {
  task: VendorTask; subtitle?: string; size?: "default" | "wide"; busy: boolean; waiting?: boolean; error: string | null;
  /** Why there is nothing to save. */
  reason?: string;
  onMissing: (() => void) | undefined; isDirty: boolean; formRef?: RefObject<HTMLFormElement | null>; returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onClose: () => void; onSubmit: () => void; children: ReactNode;
}) {
  const { t } = useTranslation("vendors");
  return (
    <FormDrawer title={t(titleKeys[task])} subtitle={subtitle} size={size} onClose={onClose} onSubmit={onSubmit}
      submitLabel={t(submitKeys[task])} isSubmitting={busy} isSubmitDisabled={waiting} isDirty={isDirty}
      disabledReason={reason} onMissing={onMissing} error={error ?? undefined} formRef={formRef} returnFocusFallbackRef={returnFocusFallbackRef}>
      {children}
    </FormDrawer>
  );
}

/**
 * Runs one write: a stable request ID across retries, the 401 hand-off, and an error banner for
 * failures that belong to no field. A refusal reason listed in `fieldReasons` is returned as
 * `fieldReason` instead, for the form to show on its field. A record that changed under the form goes to
 * `onRecordChanged`.
 */
function useWrite(onAccessChange: (error?: ApiError) => void, fieldReasons: readonly string[] = []) {
  const [busy, setBusy] = useState(false);
  const { t } = useTranslation("vendors");
  const [failureReason, setFailureReason] = useState<string | null>(null);
  const error = failureReason === null ? null : reasonMessages[failureReason] ?? t("writeFailed");
  const [fieldReason, setFieldReason] = useState<string | null>(null);
  const requestId = useRef(createRequestId("vendor"));
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  async function run(
    write: (requestId: string, signal: AbortSignal) => Promise<unknown>,
    done: () => void,
    onRecordChanged?: (saved: Vendor) => void,
  ) {
    setBusy(true);
    setFailureReason(null);
    setFieldReason(null);
    controller.current = new AbortController();
    try {
      await write(requestId.current, controller.current.signal);
      requestId.current = createRequestId("vendor");
      done();
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 401) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof RecordChangedError && onRecordChanged) {
        onRecordChanged(failure.saved as Vendor);
        return;
      }
      const reason = failure instanceof ApiError ? failure.reason : undefined;
      if (reason && fieldReasons.includes(reason)) setFieldReason(reason);
      else setFailureReason(reason ?? "");
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, fieldReason, clearFieldReason: () => setFieldReason(null), run };
}

/** The recorded reason a vendor that receives personal data has no data processing agreement. */
function DpaReasonField({ value, onChange, isDisabled, status }: {
  value: string; onChange: (value: string) => void; isDisabled: boolean; status: MissingStatus | undefined;
}) {
  const { t } = useTranslation("vendors");
  return (
    <TextArea label={t("reasonThereIsNoDataProcessingAgreement")}
      description={t("missingDpaHint")} status={status}
      value={value} onChange={onChange} rows={3} maxLength={TEXT_MAX} isDisabled={isDisabled} />
  );
}

/**
 * The agreement link the catalog publishes for the picked vendor. It is shown under the agreement link field and
 * taken only when the operator uses it: a link counts as the vendor's agreement once someone has confirmed it.
 */
function CatalogAgreementHint({ vendorName, link, isDisabled, onUse }: {
  vendorName: string; link: string; isDisabled: boolean; onUse: () => void;
}) {
  const { t } = useTranslation("vendors");
  return (
    <>
      <Text type="supporting" color="secondary" wordBreak="break-word">
        {t("catalogAgreement", { name: vendorName })} <TextLink href={link} type="inherit" isExternalLink>{link}</TextLink>
      </Text>
      <Actions>
        <Button label={t("useLink")} variant="secondary" isDisabled={isDisabled} onClick={onUse} />
      </Actions>
    </>
  );
}

/** The vendor's links, in the order the form asks for them, with their labels. */
const linkFields = [
  ["website", "website"],
  ["trustPageUrl", "trustPage"],
  ["securityPageUrl", "securityPage"],
  ["dpaUrl", "dataProcessingAgreementLink"],
  ["subprocessorsUrl", "subprocessorList"],
] as const;

type LinkField = (typeof linkFields)[number][0];

/**
 * The form's fields. On add, data shared and processing role start empty until the operator answers; the legal entity
 * and the links are empty text until given.
 */
type FormFields = Omit<VendorFields, "dataShared" | "processingRole" | "country" | "legalEntity" | LinkField>
  & { dataShared: DataShared | ""; processingRole: ProcessingRole | ""; country: string; legalEntity: string } & Record<LinkField, string>;

/** What the form holds: its fields and the recorded reason for a missing data processing agreement. */
type FormValues = FormFields & { dpaExemptionReason: string };

function formValues(vendor: Vendor | null, access: WorkspaceAccess): FormValues {
  return {
    name: vendor?.name ?? "",
    service: vendor?.service ?? "",
    ownerMemberId: vendor?.ownerMemberId ?? access.memberId,
    dataShared: vendor?.dataShared ?? "",
    processingRole: vendor?.processingRole ?? "",
    country: vendor?.country ?? "",
    contractReference: vendor?.contractReference ?? null,
    contractSignedOn: vendor?.contractSignedOn ?? null,
    dpaReference: vendor?.dpaReference ?? null,
    dpaSignedOn: vendor?.dpaSignedOn ?? null,
    legalEntity: vendor?.legalEntity ?? "",
    website: vendor?.website ?? "",
    trustPageUrl: vendor?.trustPageUrl ?? "",
    securityPageUrl: vendor?.securityPageUrl ?? "",
    dpaUrl: vendor?.dpaUrl ?? "",
    subprocessorsUrl: vendor?.subprocessorsUrl ?? "",
    dpaExemptionReason: vendor?.dpaExemptionReason ?? "",
  };
}

export function VendorFormDrawer({ access, vendor: current, suggestion = null, onClose, onSaved, onOpenExisting, onAccessChange }: {
  access: WorkspaceAccess; vendor: Vendor | null; onClose: () => void;
  /** The suggestion a new vendor is added from: its catalog vendor fills the form as a pick does, or else its name does. */
  suggestion?: VendorSuggestion | null;
  onSaved: (vendorId: string, message: string) => void;
  /** Opens a vendor the register already holds, when the catalog vendor picked is one of them. Only an add offers the catalog. */
  onOpenExisting?: (vendor: Vendor) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("vendors");
  const processingRoleOptions = Object.entries(processingRoleLabels).map(([value, label]) => ({
    value, label, description: t(`processingRoleHint.${value}`),
  }));
  // The record as the form opened it, not as a background refresh has it: a save must not write over a change unseen.
  const [vendor, setVendor] = useState(current);
  const [savedChanges, setSavedChanges] = useState<SavedChange[]>([]);
  /** The refused save chose a catalog vendor for a vendor that someone linked to another one first. */
  const [keepsOtherLink, setKeepsOtherLink] = useState(false);
  const [opened, setOpened] = useState<FormValues>(() => ({
    ...formValues(current, access), ...(suggestion ? { name: suggestion.name } : {}),
  }));
  const [{ dpaExemptionReason: reason, ...fields }, setFields] = useState<FormValues>(opened);
  const setReason = (dpaExemptionReason: string) => setFields((previous) => ({ ...previous, dpaExemptionReason }));
  const [shownBadLinks, setShownBadLinks] = useState<Partial<Record<LinkField, boolean>>>({});
  const formRef = useRef<HTMLFormElement | null>(null);
  const queryClient = useQueryClient();
  const write = useWrite(onAccessChange);
  const set = <K extends keyof FormFields>(key: K) => (value: FormFields[K]) => setFields((previous) => ({ ...previous, [key]: value }));
  const setLink = (key: LinkField) => (value: string) => {
    setFields((previous) => ({ ...previous, [key]: value }));
    // Clear an existing URL error as soon as the field becomes valid or empty.
    const trimmed = value.trim();
    if (shownBadLinks[key] && (trimmed === "" || isHttpsLink(trimmed))) {
      setShownBadLinks((previous) => ({ ...previous, [key]: false }));
    }
  };
  const blurLink = (key: LinkField) => () => {
    const trimmed = fields[key].trim();
    if (trimmed !== "" && !isHttpsLink(trimmed)) {
      setShownBadLinks((previous) => ({ ...previous, [key]: true }));
    }
  };
  // A vendor already in the register opens at once, unless the operator would lose what they entered: then they choose.
  const [registered, setRegistered] = useState<Vendor | null>(null);
  const [entityIndex, setEntityIndex] = useState(0);
  const dirty = useRef(false);
  // A catalog vendor fills what the catalog knows about the vendor. What the operator knows about their own use of it stays empty.
  // A vendor added by hand can be linked to its catalog vendor later; a linked vendor keeps the one it has.
  const linkable = vendor !== null && !vendor.catalogVendorId;
  const pick = useCatalogPick({
    onAccessChange,
    linkingVendorId: linkable && vendor ? vendor.id : undefined,
    onOpenExisting: (existing) => {
      if (dirty.current) setRegistered(existing);
      else onOpenExisting?.(existing);
    },
    onFill: (fill, picked) => {
      setEntityIndex(0);
      if (vendor) {
        // Linking fills only what the record leaves empty: what the operator wrote stays. The legal entity is taken
        // only from the catalog entity in the record's country, or with its country when the record has none.
        setFields((previous) => {
          const next = { ...previous };
          for (const key of ["service", "website", "trustPageUrl", "securityPageUrl", "subprocessorsUrl"] as const) {
            if (!previous[key].trim()) next[key] = fill[key];
          }
          if (!previous.legalEntity.trim()) {
            const country = previous.country.trim();
            const entity = country
              ? picked.legalEntities.find((candidate) => entityCountryName(candidate) === country)
              : picked.legalEntities[0];
            if (entity) {
              next.legalEntity = entity.name;
              if (!country) next.country = entityCountryName(entity);
            }
          }
          return next;
        });
        return;
      }
      // The agreement link starts empty for every pick: the catalog's is offered under the field, not filled in.
      setFields((previous) => ({ ...previous, ...fill, dpaUrl: "", dataShared: "", processingRole: "" }));
      setShownBadLinks({});
    },
  });
  const catalog = useQuery({ ...catalogQuery(access), enabled: Boolean(suggestion?.catalogVendorId) });
  const suggested = catalog.data?.vendors.find(({ id }) => id === suggestion?.catalogVendorId);
  // Only the catalog's arrival fills the form: the pick is a new object on every render.
  useEffect(() => {
    if (suggested) pick.choose(suggested);
  }, [suggested]);
  // While the register is checked for the picked vendor, nothing is typed or saved that the answer would overwrite.
  const locked = write.busy || pick.checking;
  // Validate URLs on blur or submit rather than while typing, and clear errors immediately once valid.
  const badLink = (key: LinkField) => fields[key].trim() !== "" && !isHttpsLink(fields[key].trim());
  const showBadLink = (key: LinkField) => Boolean(shownBadLinks[key]) && badLink(key);
  const linkTooLong = (key: LinkField) => characterCount(fields[key].trim()) > TEXT_MAX;
  const linkMessage = (key: LinkField) => linkTooLong(key)
    ? t("characterLimit", { number: formatCount(TEXT_MAX) }) : t("invalidLink");
  const firstBadLink = linkFields.find(([key]) => badLink(key))?.[0];
  const legalEntityTooLong = characterCount(fields.legalEntity.trim()) > TITLE_MAX;
  const personal = fields.dataShared === "personal" || fields.dataShared === "special_category";
  const hasDpa = Boolean(fields.dpaReference?.trim() || fields.dpaUrl.trim());
  const agreementLink = pick.chosen ? catalogAgreementLink(pick.chosen) : "";
  function takeCatalogAgreementLink() {
    setFields((previous) => ({ ...previous, dpaUrl: agreementLink }));
    setShownBadLinks((previous) => ({ ...previous, dpaUrl: false }));
    formRef.current?.querySelector<HTMLInputElement>('input[name="vendor-link-dpaUrl"]')?.focus();
  }
  const needsReason = (vendor?.status === "approved" || vendor?.status === "in_use") && personal && !hasDpa;
  const { showMissing, missingStatus } = useMissingInput(
    !fields.name.trim() ? ["name", t("nameRequired")]
      : !fields.country.trim() ? ["country", t("countryRequired")]
        : !fields.service.trim() ? ["service", t("serviceRequired")]
          : !fields.ownerMemberId ? ["owner", t("ownerRequired")]
            : !fields.dataShared ? ["dataShared", t("sharedRequired")]
              : !fields.processingRole ? ["processingRole", t("roleRequired")]
                : fields.contractReference?.trim() && !fields.contractSignedOn ? ["contractSigned", t("contractPair")]
                  : !fields.contractReference?.trim() && fields.contractSignedOn ? ["contract", t("contractPair")]
                    : fields.dpaReference?.trim() && !fields.dpaSignedOn ? ["agreementSigned", t("agreementPair")]
                      : !fields.dpaReference?.trim() && fields.dpaSignedOn ? ["agreement", t("agreementPair")]
                        : needsReason && !reason.trim() ? ["dpaReason", t("dpaReasonRequired")]
                          : legalEntityTooLong ? ["legalEntity", t("entityLimit", { number: formatInlineCount(TITLE_MAX) })]
                            : null,
  );
  /** Whether someone linked the vendor to another catalog vendor than the one chosen here: the first link stays. */
  const isLinkedElsewhere = (saved: Vendor) => linkable && pick.chosen !== null && saved.catalogVendorId !== null
    && saved.catalogVendorId !== pick.chosen.id;
  /** Brings the form up to date after a refused save: what the person entered stays, and the changes are named. */
  function showSavedChanges(saved: Vendor) {
    const text = (value: string | null) => value || t("notRecorded");
    const date = (value: string | null | undefined) => (value ? <DateText value={value} /> : t("notRecorded"));
    const owners = new Map([vendor?.owner, saved.owner].flatMap((person) => (person ? [[person.id, person] as const] : [])));
    const shownFields: SavedField<FormValues>[] = [
      { key: "name", label: t("name"), show: (shown) => shown.name },
      { key: "legalEntity", label: t("legalEntity"), show: (shown) => text(shown.legalEntity) },
      { key: "country", label: t("country"), show: (shown) => text(shown.country) },
      { key: "service", label: t("serviceProvided"), show: (shown) => text(shown.service) },
      {
        key: "ownerMemberId", label: t("owner"), show: (shown) => {
          const owner = owners.get(shown.ownerMemberId);
          return owner ? <Person person={owner} inline /> : null;
        },
      },
      { key: "dataShared", label: t("dataShared"), show: (shown) => (shown.dataShared ? dataSharedLabels[shown.dataShared] : text("")) },
      { key: "processingRole", label: t("processingRole"), show: (shown) => (shown.processingRole ? processingRoleLabels[shown.processingRole] : text("")) },
      { key: "contractReference", label: t("contractReference"), show: (shown) => text(shown.contractReference ?? null) },
      { key: "contractSignedOn", label: t("contractSigned"), show: (shown) => date(shown.contractSignedOn) },
      { key: "dpaReference", label: t("dataProcessingAgreement"), show: (shown) => text(shown.dpaReference ?? null) },
      { key: "dpaSignedOn", label: t("agreementSigned"), show: (shown) => date(shown.dpaSignedOn) },
      { key: "dpaExemptionReason", label: t("reasonThereIsNoDataProcessingAgreement"), show: (shown) => text(shown.dpaExemptionReason) },
      ...linkFields.map(([key, labelKey]): SavedField<FormValues> => ({ key, label: t(labelKey), show: (shown) => text(shown[key]) })),
    ];
    const next = formValues(saved, access);
    const merged = mergeSavedChanges(opened, next, { ...fields, dpaExemptionReason: reason }, shownFields);
    setVendor(saved);
    setOpened(next);
    setFields(merged.draft);
    const isElsewhere = isLinkedElsewhere(saved);
    // The picker has read the catalog that this person chose from.
    const linked = queryClient.getQueryData(catalogQuery(access).queryKey)?.vendors.find(({ id }) => id === saved.catalogVendorId);
    setKeepsOtherLink(isElsewhere);
    if (isElsewhere) pick.clear();
    setSavedChanges(isElsewhere
      ? [{ label: t("catalogReference"), saved: linked?.name ?? saved.catalogVendorId }, ...merged.changes]
      : merged.changes);
  }
  function submit() {
    const { dataShared, processingRole } = fields;
    if (pick.checking || !dataShared || !processingRole) return;
    if (firstBadLink) {
      setShownBadLinks((previous) => {
        const next = { ...previous };
        for (const [key] of linkFields) {
          if (badLink(key)) next[key] = true;
        }
        return next;
      });
      formRef.current?.querySelector<HTMLInputElement>(`input[name="vendor-link-${firstBadLink}"]`)?.focus();
      return;
    }
    const base = {
      ...fields,
      dataShared,
      processingRole,
      contractReference: fields.contractReference?.trim() || null,
      dpaReference: fields.dpaReference?.trim() || null,
      legalEntity: fields.legalEntity.trim() || null,
      website: fields.website.trim() || null,
      trustPageUrl: fields.trustPageUrl.trim() || null,
      securityPageUrl: fields.securityPageUrl.trim() || null,
      dpaUrl: fields.dpaUrl.trim() || null,
      subprocessorsUrl: fields.subprocessorsUrl.trim() || null,
    };
    setSavedChanges([]);
    void write.run((requestId, signal) => vendor
      ? saveOverRead({
        opened: vendor,
        save: (read) => changeVendor(access, read, "revisions", requestId, {
          ...base, dpaExemptionReason: reason.trim() || null, catalogVendorId: linkable ? pick.chosen?.id ?? null : null,
        }, signal),
        reload: async () => {
          const { vendor: latest } = await loadVendor(vendor.id, signal);
          // What the form asks for depends on the vendor's status, which can have changed too.
          setVendor(latest);
          return latest;
        },
        changesForm: (latest) => isLinkedElsewhere(latest)
          || hasSavedChanges(opened, formValues(latest, access), Object.keys(opened) as (keyof FormValues)[]),
      })
      : createVendor(access, requestId, {
        ...base, catalogVendorId: pick.chosen?.id ?? null, ...(suggestion ? { suggestionKey: suggestion.key } : {}),
      }, signal).then((result) => { createdId.current = result.vendor.id; }),
    () => {
      if (vendor) {
        void queryClient.invalidateQueries({
          queryKey: vendorKeys.reviewQuestionnaireDraft(access, vendor.id),
          exact: true,
        });
      }
      onSaved(vendor?.id ?? createdId.current ?? "", t(vendor ? "vendorUpdated" : "vendorAdded", { name: fields.name.trim() }));
    }, showSavedChanges);
  }
  const createdId = useRef<string | null>(null);
  const isDirty = (Object.keys(fields) as (keyof FormFields)[]).some((key) => (fields[key] ?? "") !== (opened[key] ?? ""))
    || reason !== opened.dpaExemptionReason
    || (linkable && pick.chosen !== null);
  dirty.current = isDirty;
  const entityOptions = !vendor && pick.chosen && pick.chosen.legalEntities.length > 1
    ? pick.chosen.legalEntities.map((entity, index) => {
      const code = entity.country?.trim().toUpperCase();
      return {
        value: String(index),
        label: code ? t("entityCountry", { name: entity.name, country: countryName(code) }) : entity.name,
      };
    })
    : [];
  return (
    <Shell task={vendor ? "edit" : "add"} subtitle={vendor ? t("saveRevision", { number: formatInlineCount(vendor.revision + 1) }) : undefined}
      size="wide" busy={write.busy} waiting={pick.checking} error={write.error} reason={vendor && !isDirty ? t("changeRequired") : undefined} onMissing={showMissing}
      isDirty={isDirty} formRef={formRef} onClose={onClose} onSubmit={submit}>
      {savedChanges.length > 0 && <SavedChangesNotice changes={savedChanges} description={keepsOtherLink ? t("otherCatalogLinkStays") : undefined} />}
      <FormSection title={t("vendor")}>
      {(!vendor || linkable) && <VendorCatalogPicker access={access} pick={pick} isDisabled={write.busy} linking={linkable} />}
      <TextInput label={t("name")} status={missingStatus("name")} value={fields.name} onChange={set("name")} isDisabled={locked} />
      {entityOptions.length > 0 && pick.chosen && (
        <Selector
          label={t("contractingEntity")}
          labelTooltip={t("entityHint")}
          value={String(entityIndex)}
          options={entityOptions}
          isDisabled={locked}
          onChange={(value) => {
            if (!value || !pick.chosen) return;
            const nextIndex = Number.parseInt(value, 10);
            const chosenEntity = pick.chosen.legalEntities[nextIndex];
            if (!chosenEntity) return;
            setEntityIndex(nextIndex);
            setFields((previous) => ({
              ...previous,
              legalEntity: chosenEntity.name,
              country: entityCountryName(chosenEntity),
            }));
          }}
        />
      )}
      <FieldPair>
      <TextInput label={t("legalEntity")} isOptional labelTooltip={t("legalEntityHint")} value={fields.legalEntity}
        onChange={set("legalEntity")} isDisabled={locked}
        status={missingStatus("legalEntity") ?? (legalEntityTooLong ? { type: "error", message: t("characterLimit", { number: formatInlineCount(TITLE_MAX) }) } : undefined)} />
      <TextInput label={t("country")} status={missingStatus("country")} labelTooltip={t("countryHint")} value={fields.country}
        onChange={set("country")} isDisabled={locked} />
      </FieldPair>
      <TextArea label={t("serviceProvided")} status={missingStatus("service")} value={fields.service} onChange={set("service")} rows={3} maxLength={TEXT_MAX} isDisabled={locked} />
      </FormSection>
      <FormSection title={t("ownershipAndData")}>
      <PersonPicker access={access} role="operator" label={t("owner")} status={missingStatus("owner")} value={fields.ownerMemberId}
        onChange={set("ownerMemberId")} onAuthFailure={onAccessChange} isDisabled={locked}
        isRequired knownPeople={vendor ? [vendor.owner] : undefined}
        description={shutOutOwnerNote(vendor?.owner, fields.ownerMemberId)} />
      <FieldPair>
      <Selector label={t("dataShared")} status={missingStatus("dataShared")} value={fields.dataShared} options={options(dataSharedLabels)}
        onChange={(value) => { if (value) set("dataShared")(value as DataShared); }} isDisabled={locked} />
      <Selector label={t("processingRole")} status={missingStatus("processingRole")} value={fields.processingRole} options={processingRoleOptions}
        onChange={(value) => { if (value) set("processingRole")(value as ProcessingRole); }} isDisabled={locked}
        description={fields.processingRole === "subprocessor" ? t("subprocessorHint") : undefined} />
      </FieldPair>
      {pick.chosen?.category === "ai-providers" && !fields.dataShared && (
        <Actions>
          <Text type="supporting" color="secondary">{t("usuallyHandles")}</Text>
          <Button label={t("personalData")} variant="secondary" isDisabled={locked} onClick={() => set("dataShared")("personal")} />
        </Actions>
      )}
      </FormSection>
      <FormSection title={t("agreements")}>
      <FieldPair>
      <TextInput label={t("contractReference")} status={missingStatus("contract")} isOptional value={fields.contractReference ?? ""}
        onChange={(value) => set("contractReference")(value)} isDisabled={locked} />
      {fields.contractReference?.trim() && (
        <DateField label={t("contractSigned")} status={missingStatus("contractSigned")} utcSuffix={false} value={dateValue(fields.contractSignedOn)}
          onChange={(value) => set("contractSignedOn")(value ?? null)} isDisabled={locked} />
      )}
      <TextInput label={t("dataProcessingAgreement")} status={missingStatus("agreement")} isOptional value={fields.dpaReference ?? ""}
        labelTooltip={personal ? t("agreementHint") : undefined}
        onChange={(value) => set("dpaReference")(value)} isDisabled={locked} />
      {fields.dpaReference?.trim() && (
        <DateField label={t("agreementSigned")} status={missingStatus("agreementSigned")} utcSuffix={false} value={dateValue(fields.dpaSignedOn)}
          onChange={(value) => set("dpaSignedOn")(value ?? null)} isDisabled={locked} />
      )}
      </FieldPair>
      {needsReason && <DpaReasonField value={reason} onChange={setReason} isDisabled={locked} status={missingStatus("dpaReason")} />}
      </FormSection>
      <FormSection title={t("links")}>
      <FieldPair>
      {linkFields.map(([key, labelKey]) => {
        const input = (
          <TextInput htmlName={`vendor-link-${key}`} label={t(labelKey)} isOptional type="url" value={fields[key]}
            onChange={setLink(key)} onBlur={blurLink(key)} isDisabled={locked}
            status={showBadLink(key) ? { type: "error", message: linkMessage(key) } : undefined} />
        );
        // The stack stays whether or not the hint shows, so typing in the field never remounts it.
        return key === "dpaUrl" && pick.chosen && agreementLink ? (
          <TightStack key={key}>
            {input}
            {!fields.dpaUrl.trim() && (
              <CatalogAgreementHint vendorName={pick.chosen.name} link={agreementLink} isDisabled={locked} onUse={takeCatalogAgreementLink} />
            )}
          </TightStack>
        ) : <Fragment key={key}>{input}</Fragment>;
      })}
      </FieldPair>
      </FormSection>
      {pick.chosen && <FormSection><CatalogFacts access={access} vendor={pick.chosen} /></FormSection>}
      <OverlayPresence value={registered}>
        {(existing) => (
          <ConfirmDialog
            isOpen
            onClose={() => setRegistered(null)}
            title={t("discardTitle")}
            description={t("discardHint", { name: existing.name })}
            actionLabel={t("discardChanges")}
            cancelLabel={t("keepEditing")}
            onConfirm={() => { setRegistered(null); onOpenExisting?.(existing); }}
          />
        )}
      </OverlayPresence>
    </Shell>
  );
}

type ScoreDraft = { likelihood: string | null; impact: string | null };

function scoreDraft(scores: VendorRiskScores | null | undefined): ScoreDraft {
  return { likelihood: scores ? String(scores.likelihood) : null, impact: scores ? String(scores.impact) : null };
}

/** The higher band of a pair, ranked 0 low, 1 medium, 2 high (scores 1-2, 3, 4-5). */
function peakBand(scores: VendorRiskScores): number {
  const band = (score: number) => (score <= 2 ? 0 : score === 3 ? 1 : 2);
  return Math.max(band(scores.likelihood), band(scores.impact));
}

function draftScores(draft: ScoreDraft): VendorRiskScores | null {
  return draft.likelihood && draft.impact ? { likelihood: Number(draft.likelihood), impact: Number(draft.impact) } : null;
}

/**
 * Inherent and residual likelihood and impact on the risk register's five-point scale, and the chosen treatment.
 * The residual score may not exceed the inherent one, and a treatment needs an inherent assessment.
 */
export function VendorRiskDrawer({ access, vendor, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess; vendor: Vendor; onClose: () => void; onSaved: (message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("vendors");
  const scoreOptions = (kind: "likelihood" | "impact") => RISK_SCORES.map((score) => ({
    value: String(score),
    label: t("scoreOption", { number: formatInlineCount(score), label: t(`${kind}${score}`) }),
  }));
  const treatmentOptions = Object.keys(treatmentStrategies).map((value) => ({ value, label: t(value) }));
  const [opened] = useState(() => ({
    inherent: scoreDraft(vendor.risk?.inherentScores),
    residual: scoreDraft(vendor.risk?.residualScores),
    treatment: vendor.risk?.treatment ?? null,
  }));
  const [inherent, setInherent] = useState(opened.inherent);
  const [residual, setResidual] = useState(opened.residual);
  const [treatment, setTreatment] = useState<string | null>(opened.treatment);
  const write = useWrite(onAccessChange);
  const inherentScores = draftScores(inherent);
  const residualScores = draftScores(residual);
  const half = (draft: ScoreDraft) => Boolean(draft.likelihood) !== Boolean(draft.impact);
  const { showMissing, missingStatus } = useMissingInput(
    !inherentScores ? [inherent.likelihood ? "inherentImpact" : "inherentLikelihood", t("inherentRequired")]
      : half(residual) ? [residual.likelihood ? "residualImpact" : "residualLikelihood", t("residualPair")]
        : residualScores && (
          residualScores.likelihood * residualScores.impact > inherentScores.likelihood * inherentScores.impact
          || peakBand(residualScores) > peakBand(inherentScores))
          ? ["residualLikelihood", t("residualLimit")]
          : null,
  );
  const isDirty = JSON.stringify([inherent, residual, treatment]) !== JSON.stringify([opened.inherent, opened.residual, opened.treatment]);
  function save() {
    void write.run((requestId, signal) => assessVendorRisk(access, vendor, requestId, {
      inherentScores, residualScores, treatment: treatment as VendorRiskInput["treatment"],
    }, signal), () => onSaved(t("riskAssessed", { name: vendor.name })));
  }
  const scoreFields = (
    name: "inherent" | "residual", draft: ScoreDraft, set: (next: ScoreDraft) => void,
  ) => (
    <FieldPair>
      <Selector label={t(`${name}Likelihood`)} status={missingStatus(`${name}Likelihood`)} placeholder={t("chooseLikelihood")}
        options={scoreOptions("likelihood")} value={draft.likelihood} hasClear isOptional={name === "residual"}
        isDisabled={write.busy}
        onChange={(value) => set({ ...draft, likelihood: value })} />
      <Selector label={t(`${name}Impact`)} status={missingStatus(`${name}Impact`)} placeholder={t("chooseImpact")}
        options={scoreOptions("impact")} value={draft.impact} hasClear isOptional={name === "residual"}
        isDisabled={write.busy}
        onChange={(value) => set({ ...draft, impact: value })} />
    </FieldPair>
  );
  return (
    <Shell task="risk" subtitle={vendor.name} busy={write.busy} error={write.error}
      reason={vendor.risk && !isDirty ? t("changeRequired") : undefined} onMissing={showMissing} isDirty={isDirty} onClose={onClose} onSubmit={save}>
      <FormSection title={t("inherentRisk")}>
      {scoreFields("inherent", inherent, setInherent)}
      </FormSection>
      <FormSection title={t("treatmentAndResidualRisk")}>
      <Selector label={t("treatment")} placeholder={t("chooseTreatment")} options={treatmentOptions} value={treatment}
        hasClear isOptional isDisabled={write.busy} onChange={setTreatment} />
      {scoreFields("residual", residual, setResidual)}
      </FormSection>
    </Shell>
  );
}

export function TierDrawer({ access, vendor, tiering, returnFocusFallbackRef, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess; vendor: Vendor; tiering: Tiering; returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onClose: () => void; onSaved: (message: string) => void; onAccessChange: (error?: ApiError) => void;
}) {
  const { t, i18n } = useTranslation("vendors");
  const orList = new Intl.ListFormat(i18n.language, { type: "disjunction" });
  const [answers, setAnswers] = useState<Record<string, string>>(() => ({ ...(vendor.tierAnswers ?? {}) }));
  const queryClient = useQueryClient();
  const write = useWrite(onAccessChange);
  const baselineTier = baselineTierOf(vendor, tiering);
  const applicableQuestions = applicableTierQuestions(vendor, tiering);
  const unanswered = applicableQuestions.find((question) => !answers[question.id]);
  const { showMissing, missingStatus } = useMissingInput(unanswered ? [unanswered.id, t("allQuestionsRequired")] : null);
  const isDirty = applicableQuestions.some((question) => (answers[question.id] ?? "") !== (vendor.tierAnswers?.[question.id] ?? ""));
  const resultingTier: VendorTier | null = unanswered
    ? null
    : tiering.questions.reduce<VendorTier>((current, question) => {
      const chosen = question.options.find((option) => option.id === answers[question.id]);
      return chosen ? higherTier(current, chosen.tier) : current;
    }, baselineTier);
  const resultingRule = resultingTier ? tiering.tiers.find((rule) => rule.id === resultingTier) : undefined;
  const baselineRule = tiering.tiers.find((rule) => rule.id === baselineTier);
  const requiredEvidence = resultingRule
    ? resultingRule.reviewMustExamineOneOf.length > 0
      ? (() => {
        const formatted = orList.format(resultingRule.reviewMustExamineOneOf.map((kind) => examinedKindNouns[kind]));
        return `${formatted.charAt(0).toLocaleUpperCase(i18n.language)}${formatted.slice(1)}`;
      })()
      : t("noneRequired")
    : null;
  const submitAnswers = Object.fromEntries(
    Object.entries(answers).filter(([questionId, optionId]) => {
      const question = tiering.questions.find((item) => item.id === questionId);
      return Boolean(question?.options.some((option) => option.id === optionId));
    }),
  );
  const saveTier = () => {
    void write.run((requestId, signal) => changeVendor(access, vendor, "tier", requestId, { answers: submitAnswers }, signal), () => {
      void queryClient.invalidateQueries({
        queryKey: vendorKeys.reviewQuestionnaireDraft(access, vendor.id),
        exact: true,
      });
      onSaved(t("tierSet", { name: vendor.name }));
    });
  };
  // Nothing to ask: the data shared alone sets the tier, so the choice is one confirmation, not a form.
  if (applicableQuestions.length === 0) {
    return (
      <ConfirmDialog
        isOpen
        onClose={onClose}
        title={t("setTierTitle", { level: tierLabels[baselineTier] })}
        description={t(baselineRule ? "tierWithInterval" : "tierExplanation", {
          data: vendor.dataShared && dataSharedLabels[vendor.dataShared],
          name: vendor.name,
          level: tierLabels[baselineTier],
          interval: baselineRule && reviewIntervalLabels[baselineRule.reviewInterval].toLocaleLowerCase(i18n.language),
        })}
        actionLabel={t("setTier")}
        actionVariant="primary"
        isBusy={write.busy}
        error={write.error ?? undefined}
        returnFocusFallbackRef={returnFocusFallbackRef}
        onConfirm={saveTier}
      />
    );
  }
  return (
    <Shell task="tier" subtitle={t("tierSubtitle", { name: vendor.name, data: vendor.dataShared && dataSharedLabels[vendor.dataShared] })} busy={write.busy}
      error={write.error} onMissing={showMissing} isDirty={isDirty} returnFocusFallbackRef={returnFocusFallbackRef} onClose={onClose}
      onSubmit={saveTier}>
      <FormSection title={t("questions")}>
      {applicableQuestions.map((question) => {
        const help = question.help?.trim();
        const description = help && (question.id === "system_access" || question.id === "service_dependency")
          ? t(`${question.id}Help`) : help || undefined;
        return (
          <RadioList key={question.id} label={tierQuestion(question)} status={missingStatus(question.id)} labelTooltip={description}
            value={answers[question.id] ?? ""} isDisabled={write.busy}
            onChange={(value) => setAnswers((previous) => ({ ...previous, [question.id]: value }))}>
            {question.options.map((option) => <RadioListItem key={option.id} value={option.id} label={tierAnswer(option.id, option.label)} />)}
          </RadioList>
        );
      })}
      </FormSection>
      <FormSection title={t("result")}>
      <Facts
        placement="stack"
        items={[
          {
            label: t("resultingTier"),
            value: resultingTier
              ? <Text weight="semibold">{tierLabels[resultingTier]}</Text>
              : <Text color="secondary">{t("answerAbove")}</Text>,
          },
          ...(resultingRule ? [{ label: t("reviewed"), value: <Text>{reviewIntervalLabels[resultingRule.reviewInterval]}</Text> }] : []),
          ...(requiredEvidence ? [{ label: t("requiredEvidence"), value: <Text>{requiredEvidence}</Text> }] : []),
        ]}
      />
      </FormSection>
    </Shell>
  );
}

export function ApproveDrawer({ access, vendor, today, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess; vendor: Vendor; today: string; onClose: () => void;
  onSaved: (message: string) => void; onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("vendors");
  const [approvedOn, setApprovedOn] = useState<string | null>(today);
  const [conditions, setConditions] = useState("");
  const [reason, setReason] = useState("");
  const write = useWrite(onAccessChange);
  const needsReason = (vendor.dataShared === "personal" || vendor.dataShared === "special_category")
    && !vendor.dpaReference && !vendor.dpaUrl;
  const { showMissing, missingStatus } = useMissingInput(
    !approvedOn ? ["approvedOn", t("approvalDateRequired")]
      : needsReason && !reason.trim() ? ["dpaReason", t("dpaReasonRequired")] : null,
  );
  return (
    <Shell task="approve" subtitle={vendor.name} busy={write.busy} error={write.error} onMissing={showMissing}
      isDirty={approvedOn !== today || conditions !== "" || reason !== ""} onClose={onClose}
      onSubmit={() => {
        void write.run((requestId, signal) => changeVendor(access, vendor, "approval", requestId, {
          approvedOn, conditions: conditions.trim() || null,
          // A reason recorded earlier stays when the vendor has an agreement now; only a needed one is asked for.
          dpaExemptionReason: needsReason ? reason.trim() : vendor.dpaExemptionReason,
        }, signal), () => onSaved(t("vendorApproved", { name: vendor.name })));
      }}>
      <DateField label={t("approvedOn")} status={missingStatus("approvedOn")} value={dateValue(approvedOn)} max={dateValue(today)} onChange={(value) => setApprovedOn(value ?? null)} isDisabled={write.busy} />
      <TextArea label={t("conditions")} isOptional value={conditions} onChange={setConditions} rows={3} maxLength={TEXT_MAX} isDisabled={write.busy} />
      {needsReason && <DpaReasonField value={reason} onChange={setReason} isDisabled={write.busy} status={missingStatus("dpaReason")} />}
    </Shell>
  );
}

export function StartUseDialog({ access, vendor, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess; vendor: Vendor; onClose: () => void;
  onSaved: (message: string) => void; onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("vendors");
  const write = useWrite(onAccessChange);
  return (
    <ConfirmDialog
      isOpen
      onClose={onClose}
      title={t("startUseTitle", { name: vendor.name })}
      description={t("startUseHint", { name: vendor.name })}
      actionLabel={t("markInUse")}
      actionVariant="primary"
      isBusy={write.busy}
      error={write.error ?? undefined}
      onConfirm={() => void write.run((requestId, signal) => changeVendor(access, vendor, "use", requestId, {}, signal), () => onSaved(t("vendorInUse", { name: vendor.name })))}
    />
  );
}

const reviewFieldIds: Record<ReviewDocumentKind, string> = {
  report: "vendor-review-report",
  questionnaire: "vendor-review-questionnaire",
  certificate: "vendor-review-certificate",
};

interface PrefilledFindingItem {
  key: number;
  title: string;
  description: string | null;
  riskId: string;
}

export function ReviewDrawer({
  access,
  vendor,
  rule,
  today,
  initialQuestionnaire = null,
  initialFindings = [],
  draftAnswerCount,
  returnFocusFallbackRef,
  onClose,
  onSaved,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  vendor: Vendor;
  rule: TierRule | undefined;
  today: string;
  initialQuestionnaire?: DocumentVersionChoice | null;
  initialFindings?: readonly ReviewFindingDraft[];
  /** Number of saved in-app questionnaire answers available to include as questionnaire evidence. When omitted, reads the operator's saved draft from the server. */
  draftAnswerCount?: number;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onClose: () => void;
  onSaved: (message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t, i18n } = useTranslation("vendors");
  const orList = new Intl.ListFormat(i18n.language, { type: "disjunction" });
  const queryClient = useQueryClient();
  const canUpload = canUploadDocuments(access);
  const shouldLoadDraft = draftAnswerCount === undefined && vendor.tier !== null && canReadReviewQuestions(access);
  const draftQuery = useQuery({
    ...vendorQuestionnaireDraftQuery(access, vendor.id),
    enabled: shouldLoadDraft,
  });
  const savedDraftAnswers = draftQuery.data?.draft?.answers;
  const hasSavedDraftAnswers = Boolean(savedDraftAnswers && hasAnyAnswer(savedDraftAnswers));
  const questionsQuery = useQuery({
    ...vendorReviewQuestionsQuery(access, vendor.id, vendor.revision, {}),
    enabled: shouldLoadDraft && hasSavedDraftAnswers,
  });
  useEffect(() => {
    if (draftQuery.error && isAuthError(draftQuery.error)) {
      onAccessChange(draftQuery.error);
    } else if (questionsQuery.error && isAuthError(questionsQuery.error)) {
      onAccessChange(questionsQuery.error);
    }
  }, [draftQuery.error, questionsQuery.error, onAccessChange]);
  const loadedDraftAnswerCount = useMemo(() => {
    if (!savedDraftAnswers || !questionsQuery.data) return 0;
    return countInScopeAnswers(questionsQuery.data.questions, savedDraftAnswers);
  }, [savedDraftAnswers, questionsQuery.data]);
  const effectiveDraftAnswerCount = draftAnswerCount ?? loadedDraftAnswerCount;
  const [reviewedOn, setReviewedOn] = useState<string | null>(today);
  const [report, setReport] = useState<DocumentVersionChoice | null>(null);
  const [questionnaire, setQuestionnaire] = useState<DocumentVersionChoice | null>(initialQuestionnaire);
  const [includeDraftAnswersChoice, setIncludeDraftAnswersChoice] = useState<boolean | null>(null);
  const includeDraftAnswers = includeDraftAnswersChoice ?? (effectiveDraftAnswerCount > 0);
  const [certificateDocument, setCertificateDocument] = useState<DocumentVersionChoice | null>(null);
  const [picker, setPicker] = useState<{ kind: ReviewDocumentKind; mode: DocumentPickerMode } | null>(null);
  const [certificateName, setCertificateName] = useState("");
  const [certificateExpiresOn, setCertificateExpiresOn] = useState<string | null>(null);
  const [decision, setDecision] = useState<ReviewDecision | null>(null);
  const [notes, setNotes] = useState("");
  const [prefilledFindings, setPrefilledFindings] = useState<PrefilledFindingItem[]>(() =>
    initialFindings.map((item, index) => ({
      key: index + 1,
      title: item.title,
      description: item.description ?? null,
      riskId: item.riskId ?? "",
    })),
  );
  const [finding, setFinding] = useState("");
  const [riskId, setRiskId] = useState("");
  const lastPicker = useRef<ReviewDocumentKind | null>(null);
  const formRef = useRef<HTMLFormElement | null>(null);
  const pickerRef = useRef<HTMLDivElement>(null);
  const write = useWrite(onAccessChange, reviewFieldReasons);
  const documentPicker = useDocumentVersionPicker(picker !== null, access, onAccessChange, {
    initialMode: picker?.mode ?? "existing",
    choosesOwner: true,
  });

  useLayoutEffect(() => {
    if (picker !== null) {
      lastPicker.current = picker.kind;
      pickerRef.current?.focus();
    }
  }, [picker]);

  useEffect(() => {
    if (picker !== null || lastPicker.current === null) return;
    const targetId = reviewFieldIds[lastPicker.current];
    lastPicker.current = null;
    formRef.current?.querySelector<HTMLElement>(`#${CSS.escape(targetId)}`)?.focus();
  }, [picker]);

  const required: ExaminedKind[] = rule?.reviewMustExamineOneOf ?? [];
  const provided: Record<ExaminedKind, boolean> = {
    report: report !== null,
    questionnaire: questionnaire !== null || (effectiveDraftAnswerCount > 0 && includeDraftAnswers),
    certificate: Boolean(certificateName.trim() && certificateExpiresOn && certificateDocument),
  };
  const nouns = required.map((kind) => examinedKindNouns[kind]);
  const findingTooLong = characterCount(finding.trim()) > TITLE_MAX
    || prefilledFindings.some((item) => characterCount(item.title.trim()) > TITLE_MAX);
  const { showMissing, missingStatus } = useMissingInput(
    !reviewedOn ? ["reviewedOn", t("reviewDateRequired")]
      : certificateName.trim() && !certificateExpiresOn ? ["certificateExpires", t("certificateExpiryRequired")]
        : required.length > 0 && !required.some((kind) => provided[kind])
          ? [required[0] === "certificate" && certificateName.trim() ? "certificateDocument" : required[0]!,
            t("addEvidence", { evidence: orList.format(nouns) })]
          : !decision ? ["decision", t("decisionRequired")]
            : findingTooLong ? ["finding", t("findingLimit", { number: formatInlineCount(TITLE_MAX) })] : null,
  );
  const evidenceRefused = write.fieldReason === "review_evidence_required";
  const evidenceStatus = (kind: ExaminedKind) => evidenceRefused && required.includes(kind)
    ? { type: "error" as const, message: reasonMessages.review_evidence_required } : undefined;
  const banner = write.error ?? (evidenceRefused && required.length === 0 ? reasonMessages.review_evidence_required ?? null : null);
  function submit() {
    if (!decision) return;
    const findingsPayload = [
      ...prefilledFindings
        .filter((item) => item.title.trim() !== "")
        .map((item) => ({
          title: item.title.trim(),
          ...(item.description?.trim() ? { description: item.description.trim() } : {}),
          riskId: item.riskId || null,
        })),
      ...(finding.trim() ? [{ title: finding.trim(), riskId: riskId || null }] : []),
    ];
    void write.run((requestId, signal) => changeVendor(access, vendor, "reviews", requestId, {
      reviewedOn,
      report: report && { documentId: report.documentId, version: report.version },
      questionnaire: questionnaire && { documentId: questionnaire.documentId, version: questionnaire.version },
      ...(effectiveDraftAnswerCount > 0 && includeDraftAnswers ? { useQuestionnaireDraft: true } : {}),
      certificate: certificateName.trim() ? {
        name: certificateName.trim(), expiresOn: certificateExpiresOn,
        document: certificateDocument && { documentId: certificateDocument.documentId, version: certificateDocument.version },
      } : null,
      decision,
      notes: notes.trim() || null,
      findings: findingsPayload,
    }, signal), () => {
      queryClient.removeQueries({
        queryKey: vendorKeys.reviewQuestionnaireDraft(access, vendor.id),
        exact: true,
      });
      // Recording reads the vendor's stale domains again.
      void queryClient.invalidateQueries({ queryKey: publicSignalsKey(access, vendor.id), exact: true });
      onSaved(t("reviewSaved", { name: vendor.name }));
    });
  }
  const questionnaireChanged = (questionnaire?.documentId ?? null) !== (initialQuestionnaire?.documentId ?? null)
    || (questionnaire?.version ?? null) !== (initialQuestionnaire?.version ?? null);
  const prefilledFindingsChanged = prefilledFindings.length !== initialFindings.length
    || prefilledFindings.some((item, index) => {
      const initial = initialFindings[index];
      return !initial || item.title !== initial.title || item.riskId !== (initial.riskId ?? "");
    });
  const isDirty = reviewedOn !== today || decision !== null || report !== null || questionnaireChanged
    || (effectiveDraftAnswerCount > 0 && !includeDraftAnswers) || certificateName !== ""
    || certificateExpiresOn !== null || certificateDocument !== null || notes !== "" || finding !== "" || riskId !== ""
    || prefilledFindingsChanged;
  async function confirmDocument() {
    if (!picker) return;
    if (documentPicker.mode === "upload") {
      const uploaded = await documentPicker.uploadAndSelect();
      if (!uploaded) return;
      if (picker.kind === "questionnaire") setQuestionnaire(uploaded);
      else if (picker.kind === "certificate") setCertificateDocument(uploaded);
      else setReport(uploaded);
      write.clearFieldReason();
      setPicker(null);
      return;
    }
    const choice = documentPicker.selectedChoice;
    if (!choice) return;
    if (picker.kind === "questionnaire") setQuestionnaire(choice);
    else if (picker.kind === "certificate") setCertificateDocument(choice);
    else setReport(choice);
    write.clearFieldReason();
    setPicker(null);
  }
  const pickerTitle = picker
    ? (documentPicker.mode === "upload" ? reviewDocumentUploadTitles[picker.kind] : reviewDocumentPickerTitles[picker.kind])
    : t(titleKeys.review);
  const pickerNote = documentPicker.mode === "upload" ? reviewDocumentUploadSubtitle : reviewDocumentPickerSubtitle;
  const pickerUploadUnavailable = picker !== null && documentPicker.uploadUnavailable;
  return (
    <FormDrawer
      title={pickerTitle}
      subtitle={vendor.name}
      size="wide"
      formRef={formRef}
      returnFocusFallbackRef={returnFocusFallbackRef}
      onClose={picker ? () => setPicker(null) : onClose}
      onSubmit={pickerUploadUnavailable ? undefined : (picker ? () => void confirmDocument() : submit)}
      submitLabel={pickerUploadUnavailable ? undefined : (picker ? (documentPicker.mode === "upload" ? t("uploadAndUse") : t("useThisVersion")) : t(submitKeys.review))}
      cancelIsBack={Boolean(picker && !pickerUploadUnavailable)}
      cancelLabel={picker ? (pickerUploadUnavailable ? t("close") : t("back")) : t("cancel")}
      isSubmitting={picker ? documentPicker.uploading : write.busy}
      isSubmitDisabled={picker ? documentPicker.isSubmitDisabled : false}
      isDirty={picker ? documentPicker.isDirty : isDirty}
      isParentDirty={picker !== null && isDirty}
      disabledReason={picker ? documentPicker.disabledReason : undefined}
      onMissing={picker ? documentPicker.showMissing : showMissing}
      error={picker ? (documentPicker.mode === "upload" ? (documentPicker.uploadError ?? undefined) : undefined) : (banner ?? undefined)}
    >
      {picker ? (
        <DocumentVersionPickerFields picker={documentPicker} containerRef={pickerRef}>
          <Text type="supporting" color="secondary">{pickerNote}</Text>
        </DocumentVersionPickerFields>
      ) : (
        <>
          <FormSection title={t("evidenceExamined")}>
          <DateField label={t("reviewedOn")} value={dateValue(reviewedOn)} isDisabled={write.busy}
            status={missingStatus("reviewedOn") ?? (write.fieldReason === "review_date_in_future" ? { type: "error", message: reasonMessages.review_date_in_future } : undefined)}
            onChange={(value) => { setReviewedOn(value ?? null); write.clearFieldReason(); }} />
            <DocumentField id={reviewFieldIds.report} label={t("reportReceived")} isOptional={!required.includes("report")} value={report} isDisabled={write.busy}
              status={missingStatus("report") ?? (evidenceStatus("report"))} onChoose={() => setPicker({ kind: "report", mode: "existing" })}
              onUpload={canUpload ? () => setPicker({ kind: "report", mode: "upload" }) : undefined}
              onClear={() => { setReport(null); write.clearFieldReason(); }} />
            {effectiveDraftAnswerCount > 0 && (
              <CheckboxInput
                label={t("includeAnswers", { count: effectiveDraftAnswerCount, number: formatInlineCount(effectiveDraftAnswerCount) })}
                description={includeDraftAnswers
                  ? required.includes("questionnaire")
                    ? t("draftCounts")
                    : t("draftNeedsEvidence")
                  : t("draftClearedHint")}
                value={includeDraftAnswers}
                isDisabled={write.busy}
                onChange={(checked) => {
                  setIncludeDraftAnswersChoice(checked);
                  write.clearFieldReason();
                }}
              />
            )}
            <DocumentField id={reviewFieldIds.questionnaire} label={t("questionnaire")} isOptional={!required.includes("questionnaire")} value={questionnaire} isDisabled={write.busy}
              status={missingStatus("questionnaire") ?? (evidenceStatus("questionnaire"))} onChoose={() => setPicker({ kind: "questionnaire", mode: "existing" })}
              onUpload={canUpload ? () => setPicker({ kind: "questionnaire", mode: "upload" }) : undefined}
              onClear={() => { setQuestionnaire(null); write.clearFieldReason(); }} />
            <TextInput label={t("certificate")} status={missingStatus("certificate")} isOptional={!required.includes("certificate")} labelTooltip={t("certificateHint")}
              value={certificateName} isDisabled={write.busy}
              onChange={(value) => { setCertificateName(value); write.clearFieldReason(); }} />
            {certificateName.trim() && (
              <>
                <DateField label={t("certificateExpires")} status={missingStatus("certificateExpires")} value={dateValue(certificateExpiresOn)}
                  onChange={(value) => { setCertificateExpiresOn(value ?? null); write.clearFieldReason(); }} isDisabled={write.busy} />
                <DocumentField id={reviewFieldIds.certificate} label={t("certificateDocument")} isOptional={!required.includes("certificate")} value={certificateDocument} isDisabled={write.busy}
                  description={t("certificateDocumentHint")}
                  status={missingStatus("certificateDocument") ?? (evidenceStatus("certificate"))} onChoose={() => setPicker({ kind: "certificate", mode: "existing" })}
                  onUpload={canUpload ? () => setPicker({ kind: "certificate", mode: "upload" }) : undefined}
                  onClear={() => { setCertificateDocument(null); write.clearFieldReason(); }} />
              </>
            )}
          </FormSection>
          <FormSection title={t("decision")}>
          <RadioList label={t("decision")} isLabelHidden status={missingStatus("decision")} value={decision ?? ""} onChange={(value) => setDecision(value as ReviewDecision)} isDisabled={write.busy}>
            {options(decisionLabels).map((option) => <RadioListItem key={option.value} value={option.value} label={option.label} />)}
          </RadioList>
          <TextArea label={t("notes")} isOptional value={notes} onChange={setNotes} rows={3} maxLength={TEXT_MAX} isDisabled={write.busy} />
          </FormSection>
          <FormSection title={t("findings")}>
          {prefilledFindings.length > 0 && (
            <ContentStack as="section" aria-label={t("questionnaireFindings")}>
              <Heading level={3} accessibilityLevel={2}>{t("questionnaireFindings")}</Heading>
              {prefilledFindings.map((entry, index) => (
                <TightStack key={entry.key}>
                  <TextArea
                    label={t("findingNumber", { number: formatInlineCount(index + 1) })}
                    value={entry.title}
                    rows={3}
                    maxLength={TITLE_MAX}
                    isDisabled={write.busy}
                    status={characterCount(entry.title.trim()) > TITLE_MAX
                      ? { type: "error", message: t("characterLimit", { number: formatInlineCount(TITLE_MAX) }) }
                      : undefined}
                    onChange={(next) => setPrefilledFindings((current) =>
                      current.map((item) => (item.key === entry.key ? { ...item, title: next } : item)))}
                  />
                  {entry.description && <Text color="secondary">{entry.description}</Text>}
                  {entry.title.trim() && (
                    <VendorRiskPicker
                      access={access}
                      label={t("findingRisk", { number: formatInlineCount(index + 1) })}
                      value={entry.riskId}
                      isDisabled={write.busy}
                      onChange={(next) => setPrefilledFindings((current) =>
                        current.map((item) => (item.key === entry.key ? { ...item, riskId: next } : item)))}
                      onAccessChange={onAccessChange}
                    />
                  )}
                  <Actions align="end">
                    <Button
                      label={t("remove")}
                      aria-label={t("removeFinding", { number: formatInlineCount(index + 1) })}
                      variant="ghost"
                      isDisabled={write.busy}
                      onClick={() => setPrefilledFindings((current) => current.filter((item) => item.key !== entry.key))}
                    />
                  </Actions>
                </TightStack>
              ))}
            </ContentStack>
          )}
          <TextInput
            label={prefilledFindings.length > 0 ? t("additionalFinding") : t("finding")}
            isOptional
            value={finding}
            onChange={setFinding}
            isDisabled={write.busy}
            status={characterCount(finding.trim()) > TITLE_MAX
              ? { type: "error", message: t("characterLimit", { number: formatInlineCount(TITLE_MAX) }) }
              : undefined}
          />
          {finding.trim() && (
            <VendorRiskPicker
              access={access}
              label={t("linkedRisk")}
              value={riskId}
              isDisabled={write.busy}
              onChange={setRiskId}
              onAccessChange={onAccessChange}
            />
          )}
          </FormSection>
        </>
      )}
    </FormDrawer>
  );
}

export function OffboardDrawer({ access, vendor, today, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess; vendor: Vendor; today: string; onClose: () => void;
  onSaved: (message: string) => void; onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("vendors");
  const [endedOn, setEndedOn] = useState<string | null>(today);
  const [disposition, setDisposition] = useState<DataDisposition | null>(null);
  const [confirmation, setConfirmation] = useState("");
  const [confirming, setConfirming] = useState(false);
  const write = useWrite(onAccessChange);
  const { showMissing, missingStatus } = useMissingInput(
    !endedOn ? ["endedOn", t("endDateRequired")]
      : !disposition ? ["disposition", t("dispositionRequired")]
        : !confirmation.trim() ? ["confirmation", t("confirmationRequired")] : null,
  );
  return (
    <>
      <Shell task="offboard" subtitle={vendor.name} busy={write.busy} error={write.error} onMissing={showMissing}
        isDirty={endedOn !== today || disposition !== null || confirmation !== ""} onClose={onClose}
        onSubmit={() => setConfirming(true)}>
        <DateField label={t("endedOn")} status={missingStatus("endedOn")} value={dateValue(endedOn)} max={dateValue(today)} onChange={(value) => setEndedOn(value ?? null)} isDisabled={write.busy} />
        <RadioList label={t("yourData")} status={missingStatus("disposition")} value={disposition ?? ""} onChange={(value) => setDisposition(value as DataDisposition)} isDisabled={write.busy}>
          {options(dispositionLabels).map((option) => <RadioListItem key={option.value} value={option.value} label={option.label} />)}
        </RadioList>
        <TextArea label={t("confirmation")} status={missingStatus("confirmation")} labelTooltip={t("confirmationHint")}
          value={confirmation} onChange={setConfirmation} rows={3} maxLength={TEXT_MAX} isDisabled={write.busy} />
      </Shell>
      <ConfirmDialog
        isOpen={confirming}
        onClose={() => setConfirming(false)}
        title={t("offboardTitle", { name: vendor.name })}
        description={t("offboardHint")}
        actionLabel={t("offboardVendor")}
        isBusy={write.busy}
        onConfirm={() => {
          if (!disposition) return;
          void write.run((requestId, signal) => changeVendor(access, vendor, "offboarding", requestId, {
            endedOn, dataDisposition: disposition, confirmation: confirmation.trim(),
          }, signal), () => { setConfirming(false); onSaved(t("vendorEnded", { name: vendor.name })); });
        }}
      />
    </>
  );
}

export function ReopenVendorDialog({ access, vendor, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess; vendor: Vendor; onClose: () => void;
  onSaved: (message: string) => void; onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("vendors");
  const [reason, setReason] = useState("");
  const [touched, setTouched] = useState(false);
  const write = useWrite(onAccessChange);
  const trimmed = reason.trim();
  const reasonError = !trimmed
    ? t("reasonRequired")
    : characterCount(trimmed) > TEXT_MAX
      ? t("characterLimit", { number: formatCount(TEXT_MAX) })
      : undefined;
  return (
    <ReasonDialog
      isOpen
      onClose={onClose}
      title={t("reopenTitle", { name: vendor.name })}
      consequence={t("reopenHint")}
      reasonLabel={t("reasonForReopening")}
      reasonValue={reason}
      onReasonChange={(value) => {
        setReason(value);
        if (!touched) setTouched(true);
      }}
      reasonError={touched ? reasonError : undefined}
      actionLabel={t("reopenVendor")}
      actionVariant="primary"
      isSubmitting={write.busy}
      error={write.error ?? undefined}
      onSubmit={() => {
        setTouched(true);
        if (reasonError) return;
        void write.run(
          (requestId, signal) => changeVendor(access, vendor, "reopen", requestId, { reason: trimmed }, signal),
          () => onSaved(t("vendorReopened", { name: vendor.name })),
        );
      }}
    />
  );
}

export type { VendorAction };
