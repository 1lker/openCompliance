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
import { ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import {
  hasSavedChanges, mergeSavedChanges, saveOverRead, type SavedChange, type SavedField,
} from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Facts } from "../ui/layout";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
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
  readAssessment,
  type Assessment,
  type Threat,
  type ThreatRating,
  type ThreatRatingInput,
} from "./transport";
import { useAssessmentWrite } from "./useAssessmentWrite";
import { useMissingInput } from "../ui/forms/useMissingInput";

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

type RatingDraft = { applies: boolean; likelihood: string | null; impact: string | null; note: string };

const RATING_FIELDS = ["applies", "likelihood", "impact", "note"] as const satisfies readonly (keyof RatingDraft)[];

type RatedValues = Pick<ThreatRating, "applicable" | "likelihood" | "impact" | "note">;

function ratingDraft(rating: RatedValues | undefined): RatingDraft {
  return {
    applies: rating?.applicable ?? true,
    likelihood: rating?.likelihood == null ? null : String(rating.likelihood),
    impact: rating?.impact == null ? null : String(rating.impact),
    note: rating?.note ?? "",
  };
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
function ThreatForm({ access, assessment, threat, rating: current, onClose, onAccessChange, onStale }: {
  access: WorkspaceAccess;
  assessment: Assessment;
  threat: Threat;
  rating: ThreatRating | undefined;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
  onStale: () => void;
}) {
  const { t } = useTranslation("privacy");
  // The rating as the form opened it, not as a background refresh has it: a save must not replace a newer one unseen.
  const [rating, setRating] = useState(current);
  const [draft, setDraft] = useState<RatingDraft>(() => ratingDraft(rating));
  const [savedChanges, setSavedChanges] = useState<SavedChange[]>([]);
  const [adding, setAdding] = useState(false);
  const write = useAssessmentWrite(onAccessChange, onStale);
  const sync = useAssessmentCacheSync(access);
  const toast = useActionToast();

  const opened = ratingDraft(rating);
  const { applies, likelihood, impact, note } = draft;
  const trimmedNote = note.trim();
  const likelihoodScore = scoreOf(likelihood);
  const impactScore = scoreOf(impact);
  const isDirty = applies !== opened.applies || note !== opened.note
    || (applies && (likelihood !== opened.likelihood || impact !== opened.impact));
  const canAdd = applies && !rating?.riskId;

  function input(): ThreatRatingInput | null {
    if (!applies) return { applicable: false, likelihood: null, impact: null, note: trimmedNote };
    return likelihoodScore === null || impactScore === null
      ? null
      : { applicable: true, likelihood: likelihoodScore, impact: impactScore, note: trimmedNote };
  }

  function patch(next: Partial<RatingDraft>) {
    write.clearError();
    setDraft((values) => ({ ...values, ...next }));
  }

  /** Saves the rating over the one the form opened, which it then replaces: the next save starts from it. */
  async function save(rated: ThreatRatingInput, signal: AbortSignal): Promise<ThreatRating> {
    const saved = await saveOverRead({
      opened: rating,
      save: (read) => rateThreat(access, assessment.id, threat.key, read, rated, signal),
      reload: async () => (await readAssessment(access, assessment.id, null, signal))
        .threats.find(({ threatKey }) => threatKey === threat.key),
      // A rating that already says what was entered is no change to show, such as this save when its reply was lost.
      changesForm: (latest) => hasSavedChanges(opened, ratingDraft(latest), RATING_FIELDS)
        && hasSavedChanges(ratingDraft(rated), ratingDraft(latest), RATING_FIELDS),
    });
    setRating(saved);
    return saved;
  }

  /** Brings the form up to date after a refused save: what the person entered stays, and the changes are named. */
  function showSavedChanges(saved: ThreatRating | undefined) {
    const score = (key: "likelihoodScore" | "impactScore", value: string | null) => {
      const picked = scoreOf(value);
      return picked === null ? t("hipaa.notSet") : t(`hipaa.${key}.${picked}`);
    };
    const fields: SavedField<RatingDraft>[] = [
      { key: "applies", label: t("hipaa.doesNotApply"), show: (values) => t(values.applies ? "processing.no" : "processing.yes") },
      { key: "likelihood", label: t("hipaa.likelihood"), show: (values) => score("likelihoodScore", values.likelihood) },
      { key: "impact", label: t("hipaa.impact"), show: (values) => score("impactScore", values.impact) },
      { key: "note", label: t("hipaa.note"), show: (values) => values.note || t("processing.notSet") },
    ];
    const merged = mergeSavedChanges(opened, ratingDraft(saved), draft, fields);
    setRating(saved);
    setDraft(merged.draft);
    setSavedChanges(merged.changes);
  }

  function submit() {
    const rated = input();
    if (!rated) return;
    setAdding(false);
    setSavedChanges([]);
    void write.run(
      (_requestId, signal) => save(rated, signal),
      (saved) => {
        sync.ratingSaved(assessment, saved);
        toast.done(t("hipaa.ratingSaved"));
        onClose();
      },
      "hipaa.saveRatingFailed",
      (saved) => showSavedChanges(saved as ThreatRating | undefined),
    );
  }

  function addToRiskRegister() {
    const rated = input();
    if (!canAdd || !rated) return;
    setAdding(true);
    setSavedChanges([]);
    void write.run(
      async (requestId, signal) => {
        const saved = await save(rated, signal);
        sync.ratingSaved(assessment, saved);
        // Someone else may have added this threat since the form opened: it keeps the risk it has.
        if (saved.riskId) return { linked: saved, added: false };
        try {
          return { linked: await addThreatToRiskRegister(access, assessment.id, threat, saved, requestId, signal), added: true };
        } catch (failure: unknown) {
          // The register has this person's risk, although the threat was linked to someone else's in the meantime.
          if (failure instanceof ApiError && failure.code === "threat_already_linked") sync.riskAdded();
          throw failure;
        }
      },
      ({ linked, added }) => {
        sync.ratingSaved(assessment, linked);
        // Also when the threat already had a risk: the register read here may be older than that risk.
        sync.riskAdded();
        toast.done(t(added ? "hipaa.added" : "hipaa.alreadyAdded"));
        onClose();
      },
      "hipaa.addFailed",
      (saved) => showSavedChanges(saved as ThreatRating | undefined),
    );
  }

  const { showMissing, missingStatus } = useMissingInput(applies && likelihoodScore === null ? ["likelihood", t("hipaa.chooseRating")]
    : applies && impactScore === null ? ["impact", t("hipaa.chooseRating")]
      : codePointLength(trimmedNote) > TEXT_MAX ? ["note", t("hipaa.noteLength", { limit: formatNumber(TEXT_MAX) })] : null);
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
      onMissing={showMissing}
      secondaryActions={canAdd ? (
        <Button
          label={t("hipaa.saveRisk")}
          variant="secondary"
          isLoading={write.busy && adding}
          isDisabled={write.busy && !adding}
          onClick={(event) => {
            // A form with something missing only names it, so this goes the way of the main button and moves focus too.
            if (showMissing) event.currentTarget.closest("form")?.requestSubmit();
            else addToRiskRegister();
          }}
        />
      ) : undefined}
    >
      {savedChanges.length > 0 && (
        <SavedChangesNotice
          changes={savedChanges}
          lastChange={rating ? { by: rating.ratedBy, at: rating.ratedAt } : undefined}
        />
      )}
      <FormSection title={t("hipaa.rating")} description={threatText(threat, "description")}>
        <CheckboxInput
          label={t("hipaa.doesNotApply")}
          value={!applies}
          onChange={(checked) => patch({ applies: !checked })}
          isDisabled={write.busy}
        />
        {applies && (
          <>
            <FieldPair>
              <Selector
                label={t("hipaa.likelihood")} status={missingStatus("likelihood")}
                labelTooltip={t("hipaa.suggested", { score: t(`hipaa.likelihoodScore.${threat.suggestedLikelihood}`) })}
                placeholder={t("hipaa.notSet")}
                options={RISK_SCORES.map((value) => ({ value: String(value), label: t(`hipaa.likelihoodScore.${value}`) }))}
                value={likelihood ?? undefined}
                onChange={(value) => patch({ likelihood: value })}
                isDisabled={write.busy}
              />
              <Selector
                label={t("hipaa.impact")} status={missingStatus("impact")}
                labelTooltip={t("hipaa.suggested", { score: t(`hipaa.impactScore.${threat.suggestedImpact}`) })}
                placeholder={t("hipaa.notSet")}
                options={RISK_SCORES.map((value) => ({ value: String(value), label: t(`hipaa.impactScore.${value}`) }))}
                value={impact ?? undefined}
                onChange={(value) => patch({ impact: value })}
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
          label={t("hipaa.note")} status={missingStatus("note")}
          isOptional
          rows={3}
          value={note}
          onChange={(value) => patch({ note: value })}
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
