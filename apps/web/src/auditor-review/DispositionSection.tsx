import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState, type FormEvent } from "react";
import type { WorkspaceAccess } from "../api";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { TEXT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { Actions, ContentStack, Facts, TightStack } from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import { CheckTimestamp } from "../WorkspaceOverview";
import { dispositionChoices, nextAttempt } from "./selectors";
import type { RecordedDisposition, RequestTracker, ReviewResponse, WriteOutcome } from "./types";

export function DispositionSection({
  viewer,
  review,
  role,
  busy,
  inspectedDigest,
  reloadGeneration,
  resetGeneration,
  onToggleSnapshot,
  onSubmitDisposition,
}: {
  viewer: MemberViewer;
  review: ReviewResponse;
  role: WorkspaceAccess["role"];
  busy: boolean;
  inspectedDigest?: string;
  reloadGeneration: number;
  resetGeneration: number;
  onToggleSnapshot: (digest: string, trigger: HTMLButtonElement | null) => void;
  onSubmitDisposition: (
    disposition: RecordedDisposition,
    rationale: string,
    tracker: RequestTracker,
    onCommitted: () => void,
  ) => Promise<WriteOutcome>;
}) {
  const people = useMemberPeople(viewer);
  const [formOpen, setFormOpen] = useState(false);
  const [selectedDisposition, setSelectedDisposition] = useState<RecordedDisposition>("accepted");
  const [rationale, setRationale] = useState("");

  const triggerRef = useRef<HTMLButtonElement>(null);
  const staleBannerSnapshotRef = useRef<HTMLButtonElement>(null);
  const requestRef = useRef<RequestTracker | undefined>(undefined);

  useEffect(() => {
    requestRef.current = undefined;
  }, [reloadGeneration]);

  useEffect(() => {
    if (resetGeneration === 0) return;
    requestRef.current = undefined;
    setRationale("");
    setFormOpen(false);
  }, [resetGeneration]);

  const isReviewer = role === "reviewer";
  const hasCurrentRevisionDisposition = review.disposition !== "pending_review";

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = rationale.trim();
    if (!trimmed || busy) return;
    const tracker = nextAttempt(requestRef);
    const outcome = await onSubmitDisposition(selectedDisposition, trimmed, tracker, () => {
      requestRef.current = undefined;
      setRationale("");
      setFormOpen(false);
    });
    if (outcome === "applied") {
      window.requestAnimationFrame(() => triggerRef.current?.focus());
    }
  }

  return (
    <>
      {review.currentDisposition
        && review.currentDisposition.evidenceRevisionDigest !== review.evidenceRevisionDigest && (
        <Banner
          status="warning"
          role="status"
          title="Evidence revision changed since last disposition"
          description="The prior disposition applies to an earlier revision of this evidence. Review the current evidence before recording a disposition for this revision."
          endContent={
            <Button
              ref={staleBannerSnapshotRef}
              label={
                inspectedDigest === review.currentDisposition.evidenceRevisionDigest
                  ? "Hide snapshot"
                  : "Inspect prior snapshot"
              }
              aria-expanded={inspectedDigest === review.currentDisposition.evidenceRevisionDigest}
              variant="secondary"
              size="sm"
              onClick={() =>
                onToggleSnapshot(
                  review.currentDisposition!.evidenceRevisionDigest,
                  staleBannerSnapshotRef.current,
                )
              }
            />
          }
        />
      )}

      {review.currentDisposition && (
        <Facts placement="page">
          <MetadataListItem label="Disposition recorded">
            <CheckTimestamp value={review.currentDisposition.recordedAt} />
          </MetadataListItem>
          <MetadataListItem label="Reviewer">
            {people(review.currentDisposition.reviewer)}
          </MetadataListItem>
        </Facts>
      )}

      {review.currentDisposition ? (
        <TightStack>
          <Text as="span" type="supporting" color="secondary" weight="semibold">
            Recorded rationale (Revision {review.currentDisposition.revisionNumber})
          </Text>
          <WrittenText as="p">
            {review.currentDisposition.rationale}
          </WrittenText>
        </TightStack>
      ) : (
        <Text as="p" color="secondary">
          {isReviewer
            ? "No independent disposition has been recorded for this evidence revision yet."
            : "No independent disposition has been recorded for this evidence revision yet. Awaiting review by an external auditor."}
        </Text>
      )}

      {isReviewer ? (
        formOpen ? (
          <form onSubmit={(event) => void handleSubmit(event)}>
            <ContentStack>
              <FormLayout defaultOptionality="required">
                <RadioList
                  label="Independent disposition"
                  description="Recorded for the evidence as it stands now."
                  value={selectedDisposition}
                  onChange={(value) => setSelectedDisposition(value as RecordedDisposition)}
                  isRequired
                  isDisabled={busy}
                >
                  {dispositionChoices.map((choice) => (
                    <RadioListItem
                      key={choice.value}
                      value={choice.value}
                      label={choice.label}
                      description={choice.description}
                      align="first-line"
                    />
                  ))}
                </RadioList>
                <TextArea
                  label="Disposition rationale"
                  description="Document what you inspected. Saving creates a new revision and preserves prior history."
                  value={rationale}
                  onChange={setRationale}
                  rows={3}
                  maxLength={TEXT_MAX}
                  isRequired
                  isDisabled={busy}
                />
              </FormLayout>
              <Actions>
                <Button
                  type="submit"
                  label={hasCurrentRevisionDisposition ? "Save revised disposition" : "Save disposition"}
                  isLoading={busy}
                  isDisabled={!rationale.trim() || busy}
                />
                <Button
                  label="Cancel"
                  variant="ghost"
                  isDisabled={busy}
                  onClick={() => {
                    requestRef.current = undefined;
                    setFormOpen(false);
                    window.requestAnimationFrame(() => triggerRef.current?.focus());
                  }}
                />
              </Actions>
            </ContentStack>
          </form>
        ) : (
          <Actions>
            <Button
              ref={triggerRef}
              label={hasCurrentRevisionDisposition ? "Revise disposition" : "Record disposition"}
              variant="secondary"
              size="sm"
              isDisabled={busy}
              onClick={() => {
                requestRef.current = { id: createRequestId(), attempts: 0 };
                setSelectedDisposition(review.currentDisposition?.disposition ?? "accepted");
                setRationale("");
                setFormOpen(true);
              }}
            />
          </Actions>
        )
      ) : (
        <Text as="p" color="secondary">
          Read-only for operators. Independent dispositions can only be recorded or revised by an assigned reviewer.
        </Text>
      )}
    </>
  );
}
