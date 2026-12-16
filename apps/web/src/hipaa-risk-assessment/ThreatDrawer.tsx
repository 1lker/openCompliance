import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { riskRegisterKeys } from "../risk-register/queries";
import { riskRecordHref } from "../risk-register/route";
import { readRisk } from "../risk-register/transport";
import type { ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Facts } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { impactLabels, likelihoodLabels, RiskScoreText, sourceLabels } from "./labels";
import { useAssessmentCacheSync } from "./queries";
import {
  addThreatToRiskRegister,
  RATING_SCALE,
  rateThreat,
  type Assessment,
  type Threat,
  type ThreatRating,
  type ThreatRatingInput,
} from "./transport";
import { useAssessmentWrite } from "./useAssessmentWrite";

const likelihoodOptions = RATING_SCALE.map((value) => ({ value: String(value), label: likelihoodLabels[value] ?? String(value) }));
const impactOptions = RATING_SCALE.map((value) => ({ value: String(value), label: impactLabels[value] ?? String(value) }));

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
  const risk = useQuery({
    queryKey: riskRegisterKeys.detail(access, riskId),
    queryFn: ({ signal }) => readRisk(access, riskId, withRequestTimeout(signal)),
    retry: false,
  });
  const isScopeFailure = risk.error instanceof ControlScopeError;
  useEffect(() => {
    if (isScopeFailure) onAccessChange();
  }, [isScopeFailure, onAccessChange]);
  return <Link href={riskRecordHref(riskId)}><bdi>{risk.data?.title ?? "Linked risk"}</bdi></Link>;
}

/** A completed version's rating, read only (DESIGN.md 1.6: an `InfoDrawer` for what cannot change), in the form's order. */
function ThreatPeek({ access, threat, rating, onClose, onAccessChange }: {
  access: WorkspaceAccess;
  threat: Threat;
  rating: ThreatRating | undefined;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const likelihood = rating?.applicable ? rating.likelihood : null;
  const impact = rating?.applicable ? rating.impact : null;
  const applies = likelihood !== null && impact !== null;
  return (
    <InfoDrawer title={threat.title} subtitle={sourceLabels[threat.source]} size="default" isOpen onClose={onClose}>
      <PeekBlock>
        <Text color="secondary">{threat.description}</Text>
      </PeekBlock>
      <PeekBlock>
        <Facts
          placement="stack"
          items={[
            { label: "Rating", value: rating === undefined ? "Not rated" : applies ? null : "Does not apply" },
            { label: "Likelihood", value: likelihood !== null ? likelihoodLabels[likelihood] : null },
            { label: "Impact", value: impact !== null ? impactLabels[impact] : null },
            { label: "Risk", value: likelihood !== null && impact !== null ? <RiskScoreText score={likelihood * impact} /> : null },
            { label: "Note", value: rating?.note ? <WrittenText>{rating.note}</WrittenText> : null },
            {
              label: "Risk register",
              value: rating?.riskId ? <LinkedRisk access={access} riskId={rating.riskId} onAccessChange={onAccessChange} /> : null,
            },
            { label: "Rated", value: rating ? <LastRating rating={rating} /> : null },
          ]}
        />
      </PeekBlock>
    </InfoDrawer>
  );
}

/**
 * One threat's rating in the open version (DESIGN.md pattern 2, an edit form in a `FormDrawer`): a threat applies
 * unless the reader says it does not, and while it applies its likelihood and impact start at the catalogue's
 * suggestion, said so under each until the reader changes it, and the risk they make shows as they change. A threat
 * that applies and has no risk yet can go to the risk register from here, in one action named for both of its steps:
 * the rating as the form shows it is saved (the register links only a threat whose saved rating applies), then a risk
 * owned by the reader is recorded from the catalogue's proposal, and the two are linked.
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
  const openedApplies = rating?.applicable ?? true;
  const openedLikelihood = String(rating?.likelihood ?? threat.suggestedLikelihood);
  const openedImpact = String(rating?.impact ?? threat.suggestedImpact);
  const [applies, setApplies] = useState(openedApplies);
  const [likelihood, setLikelihood] = useState(openedLikelihood);
  const [impact, setImpact] = useState(openedImpact);
  const [note, setNote] = useState(rating?.note ?? "");
  const [adding, setAdding] = useState(false);
  const write = useAssessmentWrite(onAccessChange, onStale);
  const sync = useAssessmentCacheSync(access);
  const toast = useActionToast();

  const trimmedNote = note.trim();
  const missing = codePointLength(trimmedNote) > TEXT_MAX
    ? `Keep the note to ${TEXT_MAX.toLocaleString("en")} characters.`
    : undefined;
  const isDirty = applies !== openedApplies || note !== (rating?.note ?? "")
    || (applies && (likelihood !== openedLikelihood || impact !== openedImpact));
  const canAdd = applies && !rating?.riskId;
  const isSuggestedLikelihood = rating?.likelihood == null && likelihood === String(threat.suggestedLikelihood);
  const isSuggestedImpact = rating?.impact == null && impact === String(threat.suggestedImpact);

  function input(): ThreatRatingInput {
    return applies
      ? { applicable: true, likelihood: Number(likelihood), impact: Number(impact), note: trimmedNote }
      : { applicable: false, likelihood: null, impact: null, note: trimmedNote };
  }

  function clear() {
    write.clearError();
  }

  function submit() {
    if (missing) return;
    setAdding(false);
    void write.run(
      (_requestId, signal) => rateThreat(access, assessment.id, threat.key, input(), signal),
      (saved) => {
        sync.ratingSaved(assessment, saved);
        toast.done("Rating saved");
        onClose();
      },
      "The rating could not be saved. Try again.",
    );
  }

  function addToRiskRegister() {
    if (missing || !canAdd) return;
    setAdding(true);
    void write.run(
      async (requestId, signal) => {
        const saved = await rateThreat(access, assessment.id, threat.key, input(), signal);
        sync.ratingSaved(assessment, saved);
        return addThreatToRiskRegister(access, assessment.id, threat, saved, requestId, signal);
      },
      (linked) => {
        sync.ratingSaved(assessment, linked);
        sync.riskAdded();
        toast.done("Risk added to the register");
        onClose();
      },
      "The risk could not be added. Try again.",
    );
  }

  return (
    <FormDrawer
      title={threat.title}
      subtitle={sourceLabels[threat.source]}
      onClose={onClose}
      onSubmit={submit}
      submitLabel="Save rating"
      isSubmitting={write.busy && !adding}
      isSecondarySubmitting={write.busy && adding}
      isDirty={isDirty}
      error={write.error || undefined}
      disabledReason={missing}
      isSubmitDisabled={Boolean(missing)}
      secondaryActions={canAdd ? (
        <Button
          label="Save and add to risk register"
          variant="secondary"
          isLoading={write.busy && adding}
          isDisabled={Boolean(missing) || (write.busy && !adding)}
          onClick={addToRiskRegister}
        />
      ) : undefined}
    >
      <Text color="secondary">{threat.description}</Text>
      <CheckboxInput
        label="Does not apply"
        value={!applies}
        onChange={(checked) => { clear(); setApplies(!checked); }}
        isDisabled={write.busy}
      />
      {applies && (
        <>
          <Selector
            label="Likelihood"
            description={isSuggestedLikelihood ? "Suggested" : undefined}
            options={likelihoodOptions}
            value={likelihood}
            onChange={(value) => { clear(); setLikelihood(value); }}
            isDisabled={write.busy}
          />
          <Selector
            label="Impact"
            description={isSuggestedImpact ? "Suggested" : undefined}
            options={impactOptions}
            value={impact}
            onChange={(value) => { clear(); setImpact(value); }}
            isDisabled={write.busy}
          />
          <Facts placement="stack" items={[{ label: "Risk", value: <RiskScoreText score={Number(likelihood) * Number(impact)} /> }]} />
        </>
      )}
      <TextArea
        label="Note"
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
              label: "Risk register",
              value: rating.riskId ? <LinkedRisk access={access} riskId={rating.riskId} onAccessChange={onAccessChange} /> : null,
            },
            { label: "Last rated", value: <LastRating rating={rating} /> },
          ]}
        />
      )}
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
