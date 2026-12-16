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
import type { WorkspaceAccess } from "../api";
import { ApiError, isAuthError } from "../shared/apiError";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { DateField } from "../ui/DateField";
import { Actions, ContentStack, Facts, TightStack } from "../ui/layout";
import { ConfirmDialog, ReasonDialog } from "../ui/overlay/Dialogs";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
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
import { vendorKeys, vendorQuestionnaireDraftQuery, vendorReviewQuestionsQuery } from "./queries";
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
  type VendorAction,
  type VendorFields,
  type VendorRiskInput,
  type VendorRiskScores,
  type VendorTier,
} from "./transport";
import { impactScores, likelihoodScores, RISK_SCORES, treatmentStrategies } from "../risk-register/transport";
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

const isoDate = /^\d{4}-\d{2}-\d{2}$/;

/** DateInput takes only a calendar date; anything else shows an empty field. */
function dateValue(value: string | null | undefined): DateInputProps["value"] {
  return value && isoDate.test(value) ? value as DateInputProps["value"] : undefined;
}

export type VendorTask = "add" | "edit" | "tier" | "risk" | "approve" | "use" | "review" | "offboard" | "reopen";

const titles: Record<VendorTask, string> = {
  add: "Add vendor",
  edit: "Edit vendor",
  tier: "Answer tier questions",
  risk: "Assess risk",
  approve: "Approve vendor",
  use: "Mark in use",
  review: "Record review",
  offboard: "Offboard vendor",
  reopen: "Reopen vendor",
};

const submitLabels: Record<VendorTask, string> = {
  add: "Add vendor",
  edit: "Save changes",
  tier: "Set tier",
  risk: "Save assessment",
  approve: "Approve",
  use: "Mark in use",
  review: "Record review",
  offboard: "Offboard",
  reopen: "Reopen vendor",
};

function options<T extends string>(labels: Record<T, string>) {
  return (Object.keys(labels) as T[]).map((value) => ({ value, label: labels[value] }));
}

function Shell({ task, subtitle, size, busy, waiting = false, error, missing, isDirty, formRef, returnFocusFallbackRef, onClose, onSubmit, children }: {
  task: VendorTask; subtitle?: string; size?: "default" | "wide"; busy: boolean; waiting?: boolean; error: string | null;
  missing: string | null; isDirty: boolean; formRef?: RefObject<HTMLFormElement | null>; returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onClose: () => void; onSubmit: () => void; children: ReactNode;
}) {
  return (
    <FormDrawer title={titles[task]} subtitle={subtitle} size={size} onClose={onClose} onSubmit={onSubmit}
      submitLabel={submitLabels[task]} isSubmitting={busy} isSubmitDisabled={waiting} isDirty={isDirty}
      disabledReason={missing ?? undefined} error={error ?? undefined} formRef={formRef} returnFocusFallbackRef={returnFocusFallbackRef}>
      {children}
    </FormDrawer>
  );
}

function failureText(failure: unknown): string {
  const reason = failure instanceof ApiError ? failure.reason : undefined;
  return (reason && reasonMessages[reason]) ?? "The change could not be saved. Try again.";
}

/**
 * Runs one write: a stable request ID across retries, the 401 hand-off, and an error banner for
 * failures that belong to no field. A refusal reason listed in `fieldReasons` is returned as
 * `fieldReason` instead, for the form to show on its field.
 */
function useWrite(onAccessChange: (error?: ApiError) => void, fieldReasons: readonly string[] = []) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fieldReason, setFieldReason] = useState<string | null>(null);
  const requestId = useRef(createRequestId("vendor"));
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  async function run(write: (requestId: string, signal: AbortSignal) => Promise<unknown>, done: () => void) {
    setBusy(true);
    setError(null);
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
      const reason = failure instanceof ApiError ? failure.reason : undefined;
      if (reason && fieldReasons.includes(reason)) setFieldReason(reason);
      else setError(failureText(failure));
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, fieldReason, clearFieldReason: () => setFieldReason(null), run };
}

/** The recorded reason a vendor that receives personal data has no data processing agreement. */
function DpaReasonField({ value, onChange, isDisabled }: { value: string; onChange: (value: string) => void; isDisabled: boolean }) {
  return (
    <TextArea label="Reason there is no data processing agreement"
      description="This vendor receives personal data and has no agreement reference or link."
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
  return (
    <>
      <Text type="supporting" color="secondary" wordBreak="break-word">
        The catalog lists {vendorName}&apos;s agreement at <TextLink href={link} type="inherit" isExternalLink>{link}</TextLink>
      </Text>
      <Actions>
        <Button label="Use this link" variant="secondary" isDisabled={isDisabled} onClick={onUse} />
      </Actions>
    </>
  );
}

/** The vendor's links, in the order the form asks for them, with their labels. */
const linkFields = [
  ["website", "Website"],
  ["trustPageUrl", "Trust page"],
  ["securityPageUrl", "Security page"],
  ["dpaUrl", "Data processing agreement link"],
  ["subprocessorsUrl", "Subprocessor list"],
] as const;

type LinkField = (typeof linkFields)[number][0];

/**
 * The form's fields. On add, data shared and processing role start empty until the operator answers; the legal entity
 * and the links are empty text until given.
 */
type FormFields = Omit<VendorFields, "dataShared" | "processingRole" | "legalEntity" | LinkField>
  & { dataShared: DataShared | ""; processingRole: ProcessingRole | ""; legalEntity: string } & Record<LinkField, string>;

export function VendorFormDrawer({ access, vendor, onClose, onSaved, onOpenExisting, onAccessChange }: {
  access: WorkspaceAccess; vendor: Vendor | null; onClose: () => void;
  onSaved: (vendorId: string, message: string) => void;
  /** Opens a vendor the register already holds, when the catalog vendor picked is one of them. Only an add offers the catalog. */
  onOpenExisting?: (vendor: Vendor) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [opened] = useState<FormFields>(() => ({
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
  }));
  const [fields, setFields] = useState<FormFields>(opened);
  const [reason, setReason] = useState(vendor?.dpaExemptionReason ?? "");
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
  const pick = useCatalogPick({
    onAccessChange,
    onOpenExisting: (existing) => {
      if (dirty.current) setRegistered(existing);
      else onOpenExisting?.(existing);
    },
    onFill: (fill) => {
      setEntityIndex(0);
      // The agreement link starts empty for every pick: the catalog's is offered under the field, not filled in.
      setFields((previous) => ({ ...previous, ...fill, dpaUrl: "", dataShared: "", processingRole: "" }));
      setShownBadLinks({});
    },
  });
  // While the register is checked for the picked vendor, nothing is typed or saved that the answer would overwrite.
  const locked = write.busy || pick.checking;
  // Validate URLs on blur or submit rather than while typing, and clear errors immediately once valid.
  const badLink = (key: LinkField) => fields[key].trim() !== "" && !isHttpsLink(fields[key].trim());
  const showBadLink = (key: LinkField) => Boolean(shownBadLinks[key]) && badLink(key);
  const linkTooLong = (key: LinkField) => characterCount(fields[key].trim()) > TEXT_MAX;
  const linkMessage = (key: LinkField) => linkTooLong(key)
    ? `Use ${TEXT_MAX.toLocaleString("en")} characters or fewer.` : "Enter an https address, such as https://example.com.";
  const firstBadLink = linkFields.find(([key]) => badLink(key))?.[0];
  const firstShownBadLink = linkFields.find(([key]) => showBadLink(key))?.[0];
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
  const missing = !fields.name.trim() ? "Enter the vendor name."
    : !fields.service.trim() ? "Describe the service."
      : !fields.ownerMemberId ? "Choose the owner."
      : !fields.dataShared ? "Choose the data shared."
      : !fields.processingRole ? "Choose the processing role."
      : !fields.country.trim() ? "Enter the country."
        : Boolean(fields.contractReference?.trim()) !== Boolean(fields.contractSignedOn) ? "Give the contract reference with its date."
          : Boolean(fields.dpaReference?.trim()) !== Boolean(fields.dpaSignedOn) ? "Give the agreement reference with its date."
            : needsReason && !reason.trim() ? "Record why there is no data processing agreement."
              : legalEntityTooLong ? `Keep the legal entity to ${TITLE_MAX} characters or fewer.`
                : firstShownBadLink ? (linkTooLong(firstShownBadLink) ? `Keep each link to ${TEXT_MAX.toLocaleString("en")} characters or fewer.` : "Enter each link as an https address.")
                  : null;
  function submit() {
    const { dataShared, processingRole } = fields;
    if (missing || pick.checking || !dataShared || !processingRole) return;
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
    void write.run((requestId, signal) => vendor
      ? changeVendor(access, vendor, "revisions", requestId, { ...base, dpaExemptionReason: reason.trim() || null }, signal)
      : createVendor(access, requestId, { ...base, catalogVendorId: pick.chosen?.id ?? null }, signal).then((result) => { createdId.current = result.vendor.id; }),
    () => {
      if (vendor) {
        void queryClient.invalidateQueries({
          queryKey: vendorKeys.reviewQuestionnaireDraft(access, vendor.id),
          exact: true,
        });
      }
      onSaved(vendor?.id ?? createdId.current ?? "", vendor ? `${fields.name.trim()} updated.` : `${fields.name.trim()} added.`);
    });
  }
  const createdId = useRef<string | null>(null);
  const isDirty = (Object.keys(opened) as (keyof FormFields)[]).some((key) => (fields[key] ?? "") !== (opened[key] ?? ""))
    || reason !== (vendor?.dpaExemptionReason ?? "");
  dirty.current = isDirty;
  const submitMissing = missing ?? (vendor && !isDirty ? "Make a change to save." : null);
  const entityOptions = !vendor && pick.chosen && pick.chosen.legalEntities.length > 1
    ? pick.chosen.legalEntities.map((entity, index) => {
      const code = entity.country?.trim().toUpperCase();
      return {
        value: String(index),
        label: code ? `${entity.name} (${countryName(code)})` : entity.name,
      };
    })
    : [];
  return (
    <Shell task={vendor ? "edit" : "add"} subtitle={vendor ? `Saves revision ${vendor.revision + 1}` : undefined}
      size="wide" busy={write.busy} waiting={pick.checking} error={write.error} missing={submitMissing}
      isDirty={isDirty} formRef={formRef} onClose={onClose} onSubmit={submit}>
      <FormSection title="Vendor">
      {!vendor && <VendorCatalogPicker access={access} pick={pick} isDisabled={write.busy} />}
      <TextInput label="Name" value={fields.name} onChange={set("name")} isDisabled={locked} />
      {entityOptions.length > 0 && pick.chosen && (
        <Selector
          label="Contracting entity"
          description="Updates the legal entity and country below."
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
      <TextInput label="Legal entity" isOptional description="The company you contract with." value={fields.legalEntity}
        onChange={set("legalEntity")} isDisabled={locked}
        status={legalEntityTooLong ? { type: "error", message: `Use ${TITLE_MAX} characters or fewer.` } : undefined} />
      <TextInput label="Country" description="Where the vendor processes your data." value={fields.country}
        onChange={set("country")} isDisabled={locked} />
      </FieldPair>
      <TextArea label="Service provided" value={fields.service} onChange={set("service")} rows={3} maxLength={TEXT_MAX} isDisabled={locked} />
      </FormSection>
      <FormSection title="Ownership and data">
      <PersonPicker access={access} role="operator" label="Owner" value={fields.ownerMemberId}
        onChange={set("ownerMemberId")} onAuthFailure={onAccessChange} isDisabled={locked}
        isRequired knownPeople={vendor ? [vendor.owner] : undefined} />
      <FieldPair>
      <Selector label="Data shared" value={fields.dataShared} options={options(dataSharedLabels)}
        onChange={(value) => { if (value) set("dataShared")(value as DataShared); }} isDisabled={locked} />
      <Selector label="Processing role" value={fields.processingRole} options={options(processingRoleLabels)}
        description="Subprocessors in use appear on the subprocessor list."
        onChange={(value) => { if (value) set("processingRole")(value as ProcessingRole); }} isDisabled={locked} />
      </FieldPair>
      </FormSection>
      <FormSection title="Agreements">
      <FieldPair>
      <TextInput label="Contract reference" isOptional value={fields.contractReference ?? ""}
        onChange={(value) => set("contractReference")(value)} isDisabled={locked} />
      {fields.contractReference?.trim() && (
        <DateField label="Contract signed" utcSuffix={false} value={dateValue(fields.contractSignedOn)}
          onChange={(value) => set("contractSignedOn")(value ?? null)} isDisabled={locked} />
      )}
      <TextInput label="Data processing agreement" isOptional value={fields.dpaReference ?? ""}
        description={personal ? "Needed for approval when the vendor receives personal data, unless you link it or record why there is none." : undefined}
        onChange={(value) => set("dpaReference")(value)} isDisabled={locked} />
      {fields.dpaReference?.trim() && (
        <DateField label="Agreement signed" utcSuffix={false} value={dateValue(fields.dpaSignedOn)}
          onChange={(value) => set("dpaSignedOn")(value ?? null)} isDisabled={locked} />
      )}
      </FieldPair>
      {needsReason && <DpaReasonField value={reason} onChange={setReason} isDisabled={locked} />}
      </FormSection>
      <FormSection title="Links">
      <FieldPair>
      {linkFields.map(([key, label]) => {
        const input = (
          <TextInput htmlName={`vendor-link-${key}`} label={label} isOptional type="url" value={fields[key]}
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
            title="Discard changes?"
            description={`${existing.name} is already in the register. What you entered in Add vendor will be lost.`}
            actionLabel="Discard changes"
            cancelLabel="Keep editing"
            onConfirm={() => { setRegistered(null); onOpenExisting?.(existing); }}
          />
        )}
      </OverlayPresence>
    </Shell>
  );
}

const TIER_RANK: Record<VendorTier, number> = { low: 0, medium: 1, high: 2 };

function higherTier(left: VendorTier, right: VendorTier): VendorTier {
  return TIER_RANK[right] > TIER_RANK[left] ? right : left;
}

/** The tier questions that can still raise the tier above what the data shared already sets. */
function applicableTierQuestions(vendor: Vendor, tiering: Tiering) {
  const baselineTier: VendorTier = tiering.dataShared.tiers[vendor.dataShared] ?? "low";
  return tiering.questions.filter((question) =>
    question.options.some((option) => TIER_RANK[option.tier] > TIER_RANK[baselineTier]),
  );
}

const likelihoodOptions = RISK_SCORES.map((score) => ({ value: String(score), label: `${score} ${likelihoodScores[score]}` }));
const impactOptions = RISK_SCORES.map((score) => ({ value: String(score), label: `${score} ${impactScores[score]}` }));
const treatmentOptions = options(treatmentStrategies);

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
  const missing = !inherentScores ? "Choose the inherent likelihood and impact."
    : half(residual) ? "Give the residual likelihood with its impact."
      : residualScores && !inherentScores ? "Assess the inherent risk before the residual risk."
        : residualScores && inherentScores && (
          residualScores.likelihood * residualScores.impact > inherentScores.likelihood * inherentScores.impact
          || peakBand(residualScores) > peakBand(inherentScores))
          ? "The residual risk cannot be higher than the inherent risk."
          : treatment && !inherentScores ? "Assess the inherent risk before choosing a treatment."
            : null;
  const isDirty = JSON.stringify([inherent, residual, treatment]) !== JSON.stringify([opened.inherent, opened.residual, opened.treatment]);
  function save() {
    if (missing) return;
    void write.run((requestId, signal) => assessVendorRisk(access, vendor, requestId, {
      inherentScores, residualScores, treatment: treatment as VendorRiskInput["treatment"],
    }, signal), () => onSaved(`Risk assessed for ${vendor.name}.`));
  }
  const scoreFields = (
    name: "Inherent" | "Residual", draft: ScoreDraft, set: (next: ScoreDraft) => void,
  ) => (
    <FieldPair>
      <Selector label={`${name} likelihood`} placeholder="Choose likelihood"
        options={likelihoodOptions} value={draft.likelihood} hasClear isOptional={name === "Residual"}
        isDisabled={write.busy}
        onChange={(value) => set({ ...draft, likelihood: value })} />
      <Selector label={`${name} impact`} placeholder="Choose impact"
        options={impactOptions} value={draft.impact} hasClear isOptional={name === "Residual"}
        isDisabled={write.busy}
        onChange={(value) => set({ ...draft, impact: value })} />
    </FieldPair>
  );
  return (
    <Shell task="risk" subtitle={vendor.name} busy={write.busy} error={write.error}
      missing={missing ?? (!isDirty ? "Make a change to save." : null)} isDirty={isDirty} onClose={onClose} onSubmit={save}>
      <FormSection title="Inherent risk">
      {scoreFields("Inherent", inherent, setInherent)}
      </FormSection>
      <FormSection title="Treatment and residual risk">
      <Selector label="Treatment" placeholder="Choose treatment" options={treatmentOptions} value={treatment}
        hasClear isOptional isDisabled={write.busy} onChange={setTreatment} />
      {scoreFields("Residual", residual, setResidual)}
      </FormSection>
    </Shell>
  );
}

export function TierDrawer({ access, vendor, tiering, returnFocusFallbackRef, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess; vendor: Vendor; tiering: Tiering; returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onClose: () => void; onSaved: (message: string) => void; onAccessChange: (error?: ApiError) => void;
}) {
  const [answers, setAnswers] = useState<Record<string, string>>(() => ({ ...(vendor.tierAnswers ?? {}) }));
  const queryClient = useQueryClient();
  const write = useWrite(onAccessChange);
  const baselineTier: VendorTier = tiering.dataShared.tiers[vendor.dataShared] ?? "low";
  const applicableQuestions = applicableTierQuestions(vendor, tiering);
  const missing = applicableQuestions.some((question) => !answers[question.id]) ? "Answer every question." : null;
  const isDirty = applicableQuestions.some((question) => (answers[question.id] ?? "") !== (vendor.tierAnswers?.[question.id] ?? ""));
  const resultingTier: VendorTier | null = missing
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
        return `${formatted.charAt(0).toUpperCase()}${formatted.slice(1)}`;
      })()
      : "None required"
    : null;
  const submitAnswers = Object.fromEntries(
    Object.entries(answers).filter(([questionId, optionId]) => {
      const question = tiering.questions.find((item) => item.id === questionId);
      return Boolean(question?.options.some((option) => option.id === optionId));
    }),
  );
  const saveTier = () => {
    if (missing) return;
    void write.run((requestId, signal) => changeVendor(access, vendor, "tier", requestId, { answers: submitAnswers }, signal), () => {
      void queryClient.invalidateQueries({
        queryKey: vendorKeys.reviewQuestionnaireDraft(access, vendor.id),
        exact: true,
      });
      onSaved(`Tier set for ${vendor.name}.`);
    });
  };
  // Nothing to ask: the data shared alone sets the tier, so the choice is one confirmation, not a form.
  if (applicableQuestions.length === 0) {
    return (
      <ConfirmDialog
        isOpen
        onClose={onClose}
        title={`Set tier to ${tierLabels[baselineTier]}?`}
        description={`${dataSharedLabels[vendor.dataShared]} sets ${vendor.name} to ${tierLabels[baselineTier]} tier.${
          baselineRule ? ` The tier sets how often it is reviewed: ${reviewIntervalLabels[baselineRule.reviewInterval].toLowerCase()}.` : ""}`}
        actionLabel="Set tier"
        actionVariant="primary"
        isBusy={write.busy}
        error={write.error ?? undefined}
        returnFocusFallbackRef={returnFocusFallbackRef}
        onConfirm={saveTier}
      />
    );
  }
  return (
    <Shell task="tier" subtitle={`${vendor.name} · ${dataSharedLabels[vendor.dataShared]}`} busy={write.busy}
      error={write.error} missing={missing} isDirty={isDirty} returnFocusFallbackRef={returnFocusFallbackRef} onClose={onClose}
      onSubmit={saveTier}>
      <FormSection title="Questions">
      {applicableQuestions.map((question) => {
        const help = question.help?.trim() || undefined;
        return (
          <RadioList key={question.id} label={question.text} description={help}
            value={answers[question.id] ?? ""} isDisabled={write.busy}
            onChange={(value) => setAnswers((previous) => ({ ...previous, [question.id]: value }))}>
            {question.options.map((option) => <RadioListItem key={option.id} value={option.id} label={option.label} />)}
          </RadioList>
        );
      })}
      </FormSection>
      <FormSection title="Result" description="The tier sets how often this vendor is reviewed and what a review must examine.">
      <Facts
        placement="stack"
        items={[
          {
            label: "Resulting tier",
            value: resultingTier
              ? <Text weight="semibold">{tierLabels[resultingTier]}</Text>
              : <Text color="secondary">Answer the questions above</Text>,
          },
          ...(resultingRule ? [{ label: "Reviewed", value: <Text>{reviewIntervalLabels[resultingRule.reviewInterval]}</Text> }] : []),
          ...(requiredEvidence ? [{ label: "Review must examine", value: <Text>{requiredEvidence}</Text> }] : []),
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
  const [approvedOn, setApprovedOn] = useState<string | null>(today);
  const [conditions, setConditions] = useState("");
  const [reason, setReason] = useState("");
  const write = useWrite(onAccessChange);
  const needsReason = (vendor.dataShared === "personal" || vendor.dataShared === "special_category")
    && !vendor.dpaReference && !vendor.dpaUrl;
  const missing = !approvedOn ? "Choose the approval date."
    : needsReason && !reason.trim() ? "Record why there is no data processing agreement." : null;
  return (
    <Shell task="approve" subtitle={vendor.name} busy={write.busy} error={write.error} missing={missing}
      isDirty={approvedOn !== today || conditions !== "" || reason !== ""} onClose={onClose}
      onSubmit={() => {
        if (missing) return;
        void write.run((requestId, signal) => changeVendor(access, vendor, "approval", requestId, {
          approvedOn, conditions: conditions.trim() || null,
          // A reason recorded earlier stays when the vendor has an agreement now; only a needed one is asked for.
          dpaExemptionReason: needsReason ? reason.trim() : vendor.dpaExemptionReason,
        }, signal), () => onSaved(`${vendor.name} approved.`));
      }}>
      <DateField label="Approved on" utcSuffix={false} value={dateValue(approvedOn)} onChange={(value) => setApprovedOn(value ?? null)} isDisabled={write.busy} />
      <TextArea label="Conditions" isOptional value={conditions} onChange={setConditions} rows={3} maxLength={TEXT_MAX} isDisabled={write.busy} />
      {needsReason && <DpaReasonField value={reason} onChange={setReason} isDisabled={write.busy} />}
    </Shell>
  );
}

export function StartUseDialog({ access, vendor, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess; vendor: Vendor; onClose: () => void;
  onSaved: (message: string) => void; onAccessChange: (error?: ApiError) => void;
}) {
  const write = useWrite(onAccessChange);
  return (
    <ConfirmDialog
      isOpen
      onClose={onClose}
      title={`Mark ${vendor.name} in use?`}
      description={`${vendor.name} moves from Approved to In use.`}
      actionLabel="Mark in use"
      actionVariant="primary"
      isBusy={write.busy}
      error={write.error ?? undefined}
      onConfirm={() => void write.run((requestId, signal) => changeVendor(access, vendor, "use", requestId, {}, signal), () => onSaved(`${vendor.name} is in use.`))}
    />
  );
}

const orList = new Intl.ListFormat("en", { type: "disjunction" });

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
  const missing = !reviewedOn ? "Choose the review date."
    : certificateName.trim() && !certificateExpiresOn ? "Give the certificate's expiry date."
      : required.length > 0 && !required.some((kind) => provided[kind]) ? `Add ${orList.format(nouns)}.`
        : !decision ? "Choose the review decision."
          : findingTooLong ? `Keep each finding title to ${TITLE_MAX} characters or fewer.` : null;
  const evidenceRefused = write.fieldReason === "review_evidence_required";
  const evidenceStatus = (kind: ExaminedKind) => evidenceRefused && required.includes(kind)
    ? { type: "error" as const, message: reasonMessages.review_evidence_required } : undefined;
  const banner = write.error ?? (evidenceRefused && required.length === 0 ? reasonMessages.review_evidence_required ?? null : null);
  function submit() {
    if (missing || !decision) return;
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
      onSaved(`Review of ${vendor.name} recorded.`);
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
    : titles.review;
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
      submitLabel={pickerUploadUnavailable ? undefined : (picker ? (documentPicker.mode === "upload" ? "Upload and use" : "Use this version") : submitLabels.review)}
      cancelLabel={picker ? (pickerUploadUnavailable ? "Close" : "Back") : "Cancel"}
      isSubmitting={picker ? documentPicker.uploading : write.busy}
      isSubmitDisabled={picker ? documentPicker.isSubmitDisabled : false}
      isDirty={picker ? documentPicker.isDirty : isDirty}
      disabledReason={picker ? documentPicker.disabledReason : (missing ?? undefined)}
      error={picker ? (documentPicker.mode === "upload" ? (documentPicker.uploadError ?? undefined) : undefined) : (banner ?? undefined)}
    >
      {picker ? (
        <DocumentVersionPickerFields picker={documentPicker} containerRef={pickerRef}>
          <Text type="supporting" color="secondary">{pickerNote}</Text>
        </DocumentVersionPickerFields>
      ) : (
        <>
          <FormSection title="Evidence examined">
          <DateField label="Reviewed on" value={dateValue(reviewedOn)} isDisabled={write.busy}
            status={write.fieldReason === "review_date_in_future" ? { type: "error", message: reasonMessages.review_date_in_future } : undefined}
            onChange={(value) => { setReviewedOn(value ?? null); write.clearFieldReason(); }} />
            <DocumentField id={reviewFieldIds.report} label="Report received" isOptional={!required.includes("report")} value={report} isDisabled={write.busy}
              status={evidenceStatus("report")} onChoose={() => setPicker({ kind: "report", mode: "existing" })}
              onUpload={canUpload ? () => setPicker({ kind: "report", mode: "upload" }) : undefined}
              onClear={() => { setReport(null); write.clearFieldReason(); }} />
            {effectiveDraftAnswerCount > 0 && (
              <CheckboxInput
                label={`Include in-app questionnaire answers (${effectiveDraftAnswerCount} ${effectiveDraftAnswerCount === 1 ? "answer" : "answers"})`}
                description={includeDraftAnswers
                  ? required.includes("questionnaire")
                    ? "Counts as examined questionnaire evidence for this tier. Recording a review clears the saved draft."
                    : "Recorded with this review. High-tier reviews still require a report or a certificate with its document."
                  : "Your saved draft will be cleared when this review is recorded."}
                value={includeDraftAnswers}
                isDisabled={write.busy}
                onChange={(checked) => {
                  setIncludeDraftAnswersChoice(checked);
                  write.clearFieldReason();
                }}
              />
            )}
            <DocumentField id={reviewFieldIds.questionnaire} label="Questionnaire" isOptional={!required.includes("questionnaire")} value={questionnaire} isDisabled={write.busy}
              status={evidenceStatus("questionnaire")} onChoose={() => setPicker({ kind: "questionnaire", mode: "existing" })}
              onUpload={canUpload ? () => setPicker({ kind: "questionnaire", mode: "upload" }) : undefined}
              onClear={() => { setQuestionnaire(null); write.clearFieldReason(); }} />
            <TextInput label="Certificate" isOptional={!required.includes("certificate")} description="Such as the standard and the certifying body."
              value={certificateName} isDisabled={write.busy}
              onChange={(value) => { setCertificateName(value); write.clearFieldReason(); }} />
            {certificateName.trim() && (
              <>
                <DateField label="Certificate expires" value={dateValue(certificateExpiresOn)}
                  onChange={(value) => { setCertificateExpiresOn(value ?? null); write.clearFieldReason(); }} isDisabled={write.busy} />
                <DocumentField id={reviewFieldIds.certificate} label="Certificate document" isOptional={!required.includes("certificate")} value={certificateDocument} isDisabled={write.busy}
                  description="Without its document, the certificate is kept as a note and does not count towards the tier."
                  status={evidenceStatus("certificate")} onChoose={() => setPicker({ kind: "certificate", mode: "existing" })}
                  onUpload={canUpload ? () => setPicker({ kind: "certificate", mode: "upload" }) : undefined}
                  onClear={() => { setCertificateDocument(null); write.clearFieldReason(); }} />
              </>
            )}
          </FormSection>
          <FormSection title="Decision">
          <RadioList label="Decision" value={decision ?? ""} onChange={(value) => setDecision(value as ReviewDecision)} isDisabled={write.busy}>
            {options(decisionLabels).map((option) => <RadioListItem key={option.value} value={option.value} label={option.label} />)}
          </RadioList>
          <TextArea label="Notes" isOptional value={notes} onChange={setNotes} rows={3} maxLength={TEXT_MAX} isDisabled={write.busy} />
          </FormSection>
          <FormSection title="Findings">
          {prefilledFindings.length > 0 && (
            <ContentStack as="section" aria-label="Questionnaire findings">
              <Heading level={3} accessibilityLevel={2}>Questionnaire findings</Heading>
              {prefilledFindings.map((entry, index) => (
                <TightStack key={entry.key}>
                  <TextArea
                    label={`Finding ${index + 1}`}
                    value={entry.title}
                    rows={3}
                    maxLength={TITLE_MAX}
                    isDisabled={write.busy}
                    status={characterCount(entry.title.trim()) > TITLE_MAX
                      ? { type: "error", message: `Use ${TITLE_MAX} characters or fewer.` }
                      : undefined}
                    onChange={(next) => setPrefilledFindings((current) =>
                      current.map((item) => (item.key === entry.key ? { ...item, title: next } : item)))}
                  />
                  {entry.description && <Text color="secondary">{entry.description}</Text>}
                  {entry.title.trim() && (
                    <VendorRiskPicker
                      access={access}
                      label={`Linked risk for finding ${index + 1}`}
                      value={entry.riskId}
                      isDisabled={write.busy}
                      onChange={(next) => setPrefilledFindings((current) =>
                        current.map((item) => (item.key === entry.key ? { ...item, riskId: next } : item)))}
                      onAccessChange={onAccessChange}
                    />
                  )}
                  <Actions align="end">
                    <Button
                      label="Remove"
                      aria-label={`Remove finding ${index + 1}`}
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
            label={prefilledFindings.length > 0 ? "Additional finding" : "Finding"}
            isOptional
            value={finding}
            onChange={setFinding}
            isDisabled={write.busy}
            status={characterCount(finding.trim()) > TITLE_MAX
              ? { type: "error", message: `Use ${TITLE_MAX} characters or fewer.` }
              : undefined}
          />
          {finding.trim() && (
            <VendorRiskPicker
              access={access}
              label="Linked risk"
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
  const [endedOn, setEndedOn] = useState<string | null>(today);
  const [disposition, setDisposition] = useState<DataDisposition | null>(null);
  const [confirmation, setConfirmation] = useState("");
  const [confirming, setConfirming] = useState(false);
  const write = useWrite(onAccessChange);
  const missing = !endedOn ? "Choose the end date."
    : !disposition ? "Choose what happened to your data."
      : !confirmation.trim() ? "Describe how the return or deletion was confirmed." : null;
  return (
    <>
      <Shell task="offboard" subtitle={vendor.name} busy={write.busy} error={write.error} missing={missing}
        isDirty={endedOn !== today || disposition !== null || confirmation !== ""} onClose={onClose}
        onSubmit={() => { if (!missing) setConfirming(true); }}>
        <DateField label="Relationship ended on" utcSuffix={false} value={dateValue(endedOn)} onChange={(value) => setEndedOn(value ?? null)} isDisabled={write.busy} />
        <RadioList label="Your data" value={disposition ?? ""} onChange={(value) => setDisposition(value as DataDisposition)} isDisabled={write.busy}>
          {options(dispositionLabels).map((option) => <RadioListItem key={option.value} value={option.value} label={option.label} />)}
        </RadioList>
        <TextArea label="Confirmation" description="How the vendor confirmed it, such as a deletion certificate."
          value={confirmation} onChange={setConfirmation} rows={3} maxLength={TEXT_MAX} isDisabled={write.busy} />
      </Shell>
      <ConfirmDialog
        isOpen={confirming}
        onClose={() => setConfirming(false)}
        title={`Offboard ${vendor.name}?`}
        description="The vendor ends and can no longer change until reopened. Its reviews and history stay."
        actionLabel="Offboard vendor"
        isBusy={write.busy}
        onConfirm={() => {
          if (!disposition) return;
          void write.run((requestId, signal) => changeVendor(access, vendor, "offboarding", requestId, {
            endedOn, dataDisposition: disposition, confirmation: confirmation.trim(),
          }, signal), () => { setConfirming(false); onSaved(`${vendor.name} ended.`); });
        }}
      />
    </>
  );
}

export function ReopenVendorDialog({ access, vendor, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess; vendor: Vendor; onClose: () => void;
  onSaved: (message: string) => void; onAccessChange: (error?: ApiError) => void;
}) {
  const [reason, setReason] = useState("");
  const [touched, setTouched] = useState(false);
  const write = useWrite(onAccessChange);
  const trimmed = reason.trim();
  const reasonError = !trimmed
    ? "Enter the reason."
    : characterCount(trimmed) > TEXT_MAX
      ? `Use ${TEXT_MAX.toLocaleString("en")} characters or fewer.`
      : undefined;
  return (
    <ReasonDialog
      isOpen
      onClose={onClose}
      title={`Reopen ${vendor.name}?`}
      consequence="The vendor returns to Proposed so you can edit details, resume review questionnaires, and approve it again. Its prior reviews and history stay."
      reasonLabel="Reason for reopening"
      reasonValue={reason}
      onReasonChange={(value) => {
        setReason(value);
        if (!touched) setTouched(true);
      }}
      reasonError={touched ? reasonError : undefined}
      actionLabel="Reopen vendor"
      actionVariant="primary"
      isSubmitting={write.busy}
      isSubmitDisabled={Boolean(reasonError)}
      error={write.error ?? undefined}
      onSubmit={() => {
        setTouched(true);
        if (reasonError) return;
        void write.run(
          (requestId, signal) => changeVendor(access, vendor, "reopen", requestId, { reason: trimmed }, signal),
          () => onSaved(`${vendor.name} reopened.`),
        );
      }}
    />
  );
}

export type { VendorAction };
