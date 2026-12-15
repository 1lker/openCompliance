import { Button } from "@astryxdesign/core/Button";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { riskRecordHref } from "../risk-register/route";
import type { ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ActionLink, Facts } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { impactLabels, likelihoodLabels, ratingText, scoreText, sourceLabels } from "./labels";
import { useAssessmentCacheSync } from "./queries";
import { applicabilityText } from "./ThreatsTab";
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

const likelihoodOptions = RATING_SCALE.map((value) => ({ value: String(value), label: ratingText(value, likelihoodLabels) }));
const impactOptions = RATING_SCALE.map((value) => ({ value: String(value), label: ratingText(value, impactLabels) }));

function LastRating({ rating }: { rating: ThreatRating }) {
  return <Person person={rating.ratedBy} secondary={<DateText value={rating.ratedAt} withTime />} inline size="supporting" />;
}

function linkedRiskAction(rating: ThreatRating | undefined) {
  return rating?.riskId ? <ActionLink href={riskRecordHref(rating.riskId)} label="Open the linked risk" /> : null;
}

/** A completed version's rating, read only (DESIGN.md 1.6: an `InfoDrawer` for what cannot change). */
function ThreatPeek({ threat, rating, onClose }: { threat: Threat; rating: ThreatRating | undefined; onClose: () => void }) {
  return (
    <InfoDrawer title={threat.title} subtitle={sourceLabels[threat.source]} size="default" isOpen onClose={onClose}>
      <PeekBlock>
        <Facts
          placement="stack"
          items={[
            { label: "Applies", value: applicabilityText(rating) },
            { label: "Likelihood × impact", value: rating?.applicable ? scoreText(rating) : null },
            { label: "Note", value: rating?.note ? <WrittenText>{rating.note}</WrittenText> : null },
            { label: "Rated", value: rating ? <LastRating rating={rating} /> : null },
            { label: "Risk register", value: linkedRiskAction(rating) },
          ]}
        />
      </PeekBlock>
      <PeekBlock>
        <Text color="secondary">{threat.description}</Text>
      </PeekBlock>
    </InfoDrawer>
  );
}

type Applies = "applies" | "does_not_apply" | "";

/**
 * One threat's rating in the open version (DESIGN.md pattern 2, an edit form in a `FormDrawer`): whether it applies,
 * and if it does its likelihood and impact, which start at the catalogue's suggestion. A threat that applies and has no
 * risk yet can go to the risk register from here: the rating is saved, a risk owned by the reader is recorded from the
 * catalogue's proposal, and the two are linked.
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
  const openedApplies: Applies = rating === undefined ? "" : rating.applicable ? "applies" : "does_not_apply";
  const openedLikelihood = String(rating?.likelihood ?? threat.suggestedLikelihood);
  const openedImpact = String(rating?.impact ?? threat.suggestedImpact);
  const [applies, setApplies] = useState<Applies>(openedApplies);
  const [likelihood, setLikelihood] = useState(openedLikelihood);
  const [impact, setImpact] = useState(openedImpact);
  const [note, setNote] = useState(rating?.note ?? "");
  const [adding, setAdding] = useState(false);
  const write = useAssessmentWrite(onAccessChange, onStale);
  const sync = useAssessmentCacheSync(access);
  const toast = useActionToast();

  const trimmedNote = note.trim();
  const missing = applies === "" ? "Choose whether this threat applies."
    : codePointLength(trimmedNote) > TEXT_MAX ? `Keep the note to ${TEXT_MAX.toLocaleString("en")} characters.`
      : undefined;
  const isDirty = applies !== openedApplies || note !== (rating?.note ?? "")
    || (applies === "applies" && (likelihood !== openedLikelihood || impact !== openedImpact));
  const canAdd = applies === "applies" && !rating?.riskId;

  function input(): ThreatRatingInput {
    return applies === "applies"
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
          label="Add to risk register"
          variant="secondary"
          isLoading={write.busy && adding}
          isDisabled={Boolean(missing) || (write.busy && !adding)}
          onClick={addToRiskRegister}
        />
      ) : undefined}
    >
      <Text color="secondary">{threat.description}</Text>
      <RadioList
        label="Applies"
        orientation="horizontal"
        value={applies}
        onChange={(value) => { clear(); setApplies(value === "applies" ? "applies" : "does_not_apply"); }}
        isDisabled={write.busy}
      >
        <RadioListItem value="applies" label="Applies" />
        <RadioListItem value="does_not_apply" label="Does not apply" />
      </RadioList>
      {applies === "applies" && (
        <>
          <Selector
            label="Likelihood"
            options={likelihoodOptions}
            value={likelihood}
            onChange={(value) => { clear(); setLikelihood(value); }}
            isDisabled={write.busy}
          />
          <Selector
            label="Impact"
            options={impactOptions}
            value={impact}
            onChange={(value) => { clear(); setImpact(value); }}
            isDisabled={write.busy}
          />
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
            { label: "Risk register", value: linkedRiskAction(rating) },
            { label: "Last rated", value: rating ? <LastRating rating={rating} /> : null },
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
    : <ThreatPeek threat={props.threat} rating={props.rating} onClose={props.onClose} />;
}
