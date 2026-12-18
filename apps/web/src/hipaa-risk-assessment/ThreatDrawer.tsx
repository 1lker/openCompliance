import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { riskRegisterKeys } from "../risk-register/queries";
import { riskRecordHref } from "../risk-register/route";
import {
  isRiskScore,
  readRisk,
  RISK_SCORES,
  type RiskScore,
} from "../risk-register/transport";
import type { ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Facts } from "../ui/layout";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { ratingBand, RiskBandText, threatText } from "./labels";
import { useAssessmentCacheSync } from "./queries";
import {
  addThreatToRiskRegister,
  rateThreat,
  type Assessment,
  type Threat,
  type ThreatRating,
  type ThreatRatingInput,
} from "./transport";
import { useAssessmentWrite } from "./useAssessmentWrite";

/** A picked score, or null while the field is empty. */
function scoreOf(value: string | null): RiskScore | null {
  const score = Number(value);
  return value !== null && isRiskScore(score) ? score : null;
}

function LastRating({ rating }: { rating: ThreatRating }) {
  return <Person person={rating.ratedBy} secondary={<DateText value={rating.ratedAt} withTime />} inline size="supporting" />;
}

/**
 * The risk register record a threat became, named by its title (read from the register; a risk that cannot be read is
 * still linked, as "Linked risk").
 */
function LinkedRisk({ access, riskId, onAccessChange }: {
  access: WorkspaceAccess;
  riskId: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("privacy");
  const risk = useQuery({
    queryKey: riskRegisterKeys.detail(access, riskId),
    queryFn: ({ signal }) => readRisk(access, riskId, withRequestTimeout(signal)),
    retry: false,
  });
  const isScopeFailure = risk.error instanceof ControlScopeError;
  useEffect(() => {
    if (isScopeFailure) onAccessChange();
  }, [isScopeFailure, onAccessChange]);
  return <Link href={riskRecordHref(riskId)}><bdi>{risk.data?.title ?? t("hipaa.linkedRisk")}</bdi></Link>;
}

/** A completed version's rating, read only (DESIGN.md 1.6: an `InfoDrawer` for what cannot change), in the form's order. */
function ThreatPeek({ access, threat, rating, onClose, onAccessChange }: {
  access: WorkspaceAccess;
  threat: Threat;
  rating: ThreatRating | undefined;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("privacy");
  const likelihood = rating?.applicable ? rating.likelihood : null;
  const impact = rating?.applicable ? rating.impact : null;
  const applies = likelihood !== null && impact !== null;
  return (
    <InfoDrawer title={threatText(threat, "title")} subtitle={t(`hipaa.source.${threat.source}`)} size="default" isOpen onClose={onClose}>
      <PeekBlock title={t("hipaa.rating")}>
        <Facts
          placement="stack"
          items={[
            { label: t("hipaa.rating"), value: rating === undefined ? t("hipaa.notRated") : applies ? null : t("hipaa.doesNotApply") },
            { label: t("hipaa.likelihood"), value: likelihood !== null ? t(`hipaa.likelihoodScore.${likelihood}`) : null },
            { label: t("hipaa.impact"), value: impact !== null ? t(`hipaa.impactScore.${impact}`) : null },
            {
              label: t("hipaa.risk"),
              value: likelihood !== null && impact !== null ? <RiskBandText band={ratingBand(likelihood, impact)} /> : null,
            },
            { label: t("hipaa.note"), value: rating?.note ? <WrittenText>{rating.note}</WrittenText> : null },
            {
              label: t("hipaa.riskRegister"),
              value: rating?.riskId ? <LinkedRisk access={access} riskId={rating.riskId} onAccessChange={onAccessChange} /> : null,
            },
            { label: t("hipaa.rated"), value: rating ? <LastRating rating={rating} /> : null },
          ]}
        />
      </PeekBlock>
      <PeekBlock title={t("processing.description")}>
        <Text color="secondary">{threatText(threat, "description")}</Text>
      </PeekBlock>
    </InfoDrawer>
  );
}

/**
 * One threat's rating in the open version (DESIGN.md pattern 2, an edit form in a `FormDrawer`): a threat applies
 * unless the reader says it does not, and while it applies the reader picks its likelihood and impact, both required.
 * They start at the reader's saved rating, or empty: the catalogue's suggestion is only a hint under each field, never
 * a rating nobody picked. The band they make, as the risk register would give it, shows as they change. A threat that
 * applies and has no risk yet can go to the risk register from here, in one action whose name says it saves: the rating
 * as the form shows it is saved (the register links only a threat whose saved rating applies), then a risk owned by the
 * reader is recorded from the catalogue's proposal at the picked scores, and the two are linked.
 */
function ThreatForm({ access, assessment, threat, rating, onClose, onAccessChange, onStale }: {
  access: WorkspaceAccess;
  assessment: Assessment;
  threat: Threat;
  rating: ThreatRating | undefined;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
  onStale: () => void;
}) {
  const { t } = useTranslation("privacy");
  const openedApplies = rating?.applicable ?? true;
  const openedLikelihood = rating?.likelihood == null ? null : String(rating.likelihood);
  const openedImpact = rating?.impact == null ? null : String(rating.impact);
  const [applies, setApplies] = useState(openedApplies);
  const [likelihood, setLikelihood] = useState(openedLikelihood);
  const [impact, setImpact] = useState(openedImpact);
  const [note, setNote] = useState(rating?.note ?? "");
  const [adding, setAdding] = useState(false);
  const write = useAssessmentWrite(onAccessChange, onStale);
  const sync = useAssessmentCacheSync(access);
  const toast = useActionToast();

  const trimmedNote = note.trim();
  const likelihoodScore = scoreOf(likelihood);
  const impactScore = scoreOf(impact);
  const missing = applies && (likelihoodScore === null || impactScore === null)
    ? t("hipaa.chooseRating")
    : codePointLength(trimmedNote) > TEXT_MAX ? t("hipaa.noteLength", { limit: formatNumber(TEXT_MAX) })
      : undefined;
  const isDirty = applies !== openedApplies || note !== (rating?.note ?? "")
    || (applies && (likelihood !== openedLikelihood || impact !== openedImpact));
  const canAdd = applies && !rating?.riskId;

  function input(): ThreatRatingInput | null {
    if (!applies) return { applicable: false, likelihood: null, impact: null, note: trimmedNote };
    return likelihoodScore === null || impactScore === null
      ? null
      : { applicable: true, likelihood: likelihoodScore, impact: impactScore, note: trimmedNote };
  }

  function clear() {
    write.clearError();
  }

  function submit() {
    const rated = input();
    if (missing || !rated) return;
    setAdding(false);
    void write.run(
      (_requestId, signal) => rateThreat(access, assessment.id, threat.key, rated, signal),
      (saved) => {
        sync.ratingSaved(assessment, saved);
        toast.done(t("hipaa.ratingSaved"));
        onClose();
      },
      "hipaa.saveRatingFailed",
    );
  }

  function addToRiskRegister() {
    const rated = input();
    if (missing || !canAdd || !rated) return;
    setAdding(true);
    void write.run(
      async (requestId, signal) => {
        const saved = await rateThreat(access, assessment.id, threat.key, rated, signal);
        sync.ratingSaved(assessment, saved);
        return addThreatToRiskRegister(access, assessment.id, threat, saved, requestId, signal);
      },
      (linked) => {
        sync.ratingSaved(assessment, linked);
        sync.riskAdded();
        toast.done(t("hipaa.added"));
        onClose();
      },
      "hipaa.addFailed",
    );
  }

  return (
    <FormDrawer
      title={threatText(threat, "title")}
      subtitle={t(`hipaa.source.${threat.source}`)}
      onClose={onClose}
      onSubmit={submit}
      cancelLabel={t("actions.cancel")}
      submitLabel={t("hipaa.saveRating")}
      isSubmitting={write.busy && !adding}
      isSecondarySubmitting={write.busy && adding}
      isDirty={isDirty}
      error={write.error || undefined}
      disabledReason={missing}
      isSubmitDisabled={Boolean(missing)}
      secondaryActions={canAdd ? (
        <Button
          label={t("hipaa.saveRisk")}
          variant="secondary"
          isLoading={write.busy && adding}
          isDisabled={Boolean(missing) || (write.busy && !adding)}
          onClick={addToRiskRegister}
        />
      ) : undefined}
    >
      <FormSection title={t("hipaa.rating")} description={threatText(threat, "description")}>
        <CheckboxInput
          label={t("hipaa.doesNotApply")}
          value={!applies}
          onChange={(checked) => { clear(); setApplies(!checked); }}
          isDisabled={write.busy}
        />
        {applies && (
          <>
            <FieldPair>
              <Selector
                label={t("hipaa.likelihood")}
                labelTooltip={t("hipaa.suggested", { score: t(`hipaa.likelihoodScore.${threat.suggestedLikelihood}`) })}
                placeholder={t("hipaa.notSet")}
                options={RISK_SCORES.map((value) => ({ value: String(value), label: t(`hipaa.likelihoodScore.${value}`) }))}
                value={likelihood ?? undefined}
                onChange={(value) => { clear(); setLikelihood(value); }}
                isDisabled={write.busy}
              />
              <Selector
                label={t("hipaa.impact")}
                labelTooltip={t("hipaa.suggested", { score: t(`hipaa.impactScore.${threat.suggestedImpact}`) })}
                placeholder={t("hipaa.notSet")}
                options={RISK_SCORES.map((value) => ({ value: String(value), label: t(`hipaa.impactScore.${value}`) }))}
                value={impact ?? undefined}
                onChange={(value) => { clear(); setImpact(value); }}
                isDisabled={write.busy}
              />
            </FieldPair>
            {likelihoodScore !== null && impactScore !== null && (
              <Facts
                placement="stack"
                items={[{ label: t("hipaa.risk"), value: <RiskBandText band={ratingBand(likelihoodScore, impactScore)} /> }]}
              />
            )}
          </>
        )}
        <TextArea
          label={t("hipaa.note")}
          isOptional
          rows={3}
          value={note}
          onChange={(value) => { clear(); setNote(value); }}
          isDisabled={write.busy}
        />
        {rating && (
          <Facts
            placement="stack"
            items={[
              {
                label: t("hipaa.riskRegister"),
                value: rating.riskId ? <LinkedRisk access={access} riskId={rating.riskId} onAccessChange={onAccessChange} /> : null,
              },
              { label: t("hipaa.lastRated"), value: <LastRating rating={rating} /> },
            ]}
          />
        )}
      </FormSection>
    </FormDrawer>
  );
}

/** The drawer a threat row opens: its rating to change while the version is open, read only once it is completed. */
export function ThreatDrawer(props: {
  access: WorkspaceAccess;
  assessment: Assessment;
  threat: Threat;
  rating: ThreatRating | undefined;
  isEditable: boolean;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
  onStale: () => void;
}) {
  return props.isEditable
    ? <ThreatForm {...props} />
    : (
      <ThreatPeek
        access={props.access}
        threat={props.threat}
        rating={props.rating}
        onClose={props.onClose}
        onAccessChange={props.onAccessChange}
      />
    );
}
