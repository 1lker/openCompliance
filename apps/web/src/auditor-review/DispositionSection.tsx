import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState, type FormEvent } from "react";
import type { WorkspaceAccess } from "../api";
import { CheckTimestamp } from "../WorkspaceOverview";
import { dispositionChoices, nextAttempt } from "./selectors";
import { createReviewRequestId } from "./transport";
import type { RecordedDisposition, RequestTracker, ReviewResponse, WriteOutcome } from "./types";

export function DispositionSection({
  review,
  role,
  busy,
  inspectedDigest,
  reloadGeneration,
  resetGeneration,
  onToggleSnapshot,
  onSubmitDisposition,
}: {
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
          description={
            <>
              The prior disposition applies to revision{" "}
              <Code size="inherit" className="auditor-digest">
                {review.currentDisposition.evidenceRevisionDigest}
              </Code>
              . Review the current evidence before recording a disposition for this revision.
            </>
          }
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

      <div className="auditor-review-metadata">
        <MetadataList label={{ position: "top" }} orientation="horizontal">
          <MetadataListItem label="Check ID">
            <Code size="inherit" className="auditor-digest">{review.checkId}</Code>
          </MetadataListItem>
          <MetadataListItem label="Evidence revision">
            <Code size="inherit" className="auditor-digest">{review.evidenceRevisionDigest}</Code>
          </MetadataListItem>
          {review.currentDisposition && (
            <MetadataListItem label="Disposition recorded">
              <CheckTimestamp value={review.currentDisposition.recordedAt} />
            </MetadataListItem>
          )}
          {review.currentDisposition && (
            <MetadataListItem label="Reviewer">
              <Code size="inherit" className="auditor-member-id">
                {review.currentDisposition.reviewerMemberId}
              </Code>
            </MetadataListItem>
          )}
        </MetadataList>
      </div>

      {review.currentDisposition ? (
        <div className="auditor-rationale-block">
          <VStack gap={1}>
            <Text as="span" type="supporting" color="secondary" weight="semibold">
              Recorded rationale (Revision {review.currentDisposition.revisionNumber})
            </Text>
            <Text as="p" className="auditor-prose">
              {review.currentDisposition.rationale}
            </Text>
          </VStack>
        </div>
      ) : (
        <Text as="p" color="secondary">
          {isReviewer
            ? "No independent disposition has been recorded for this evidence revision yet."
            : "No independent disposition has been recorded for this evidence revision yet. Awaiting review by an external auditor."}
        </Text>
      )}

      {isReviewer ? (
        formOpen ? (
          <form className="auditor-form-surface" onSubmit={(event) => void handleSubmit(event)}>
            <VStack gap={4}>
              <RadioList
                label="Independent disposition"
                description="Bound to the current check ID and evidence revision digest."
                value={selectedDisposition}
                onChange={(value) => setSelectedDisposition(value as RecordedDisposition)}
                isRequired
                isDisabled={busy}
                width="100%"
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
                maxLength={2000}
                isRequired
                isDisabled={busy}
                width="100%"
              />
              <HStack gap={2} wrap="wrap" className="auditor-action-bar">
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
              </HStack>
            </VStack>
          </form>
        ) : (
          <HStack gap={2} wrap="wrap" className="auditor-action-bar">
            <Button
              ref={triggerRef}
              label={hasCurrentRevisionDisposition ? "Revise disposition" : "Record disposition"}
              variant="secondary"
              size="sm"
              isDisabled={busy}
              onClick={() => {
                requestRef.current = { id: createReviewRequestId(), attempts: 0 };
                setSelectedDisposition(review.currentDisposition?.disposition ?? "accepted");
                setRationale("");
                setFormOpen(true);
              }}
            />
          </HStack>
        )
      ) : (
        <div className="auditor-readonly-note">
          <Text as="p" type="supporting" color="secondary">
            Read-only for operators. Independent dispositions can only be recorded or revised by an assigned reviewer.
          </Text>
        </div>
      )}
    </>
  );
}
