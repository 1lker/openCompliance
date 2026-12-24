import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useId, useRef, useState, type FormEvent, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { FollowUpTurnStateText } from "../audit-engagements/FollowUpThreadPanel";
import { engagementHref } from "../audit-engagements/helpers";
import { pinnedCheckEngagementHref } from "../audit-engagements/reviewerRunLinks";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { TEXT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { Actions, ContentStack, Facts, IndentedRow, InlineFacts, InlineRow, ListRow, Rows, TightStack } from "../ui/layout";
import { formatCount, formatDateTime } from "../ui/format";
import { useUnsavedText } from "../ui/overlay/useUnsavedText";
import { DispositionText } from "../ui/status/DispositionText";
import { WrittenText } from "../ui/WrittenText";
import { dispositionScope } from "../audit-engagements/opinionNotice";
import { CheckTimestamp } from "../WorkspaceOverview";
import { MessagePicker } from "./MessageTemplates";
import { dispositionChoices, nextAttempt } from "./selectors";
import type { EngagementCheckReview, RecordedDisposition, RequestTracker, ReviewResponse, WriteOutcome } from "./types";
import { TextLink } from "../ui/layout/TextLink";

export function DispositionSection({
  viewer,
  review,
  role,
  busy,
  formOpen,
  triggerRef,
  onCloseForm,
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
  formOpen: boolean;
  triggerRef: RefObject<HTMLButtonElement | null>;
  onCloseForm: () => void;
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
  const { t } = useTranslation("audit-review");
  const people = useMemberPeople(viewer);
  const [selectedDisposition, setSelectedDisposition] = useState<RecordedDisposition | null>(null);
  const [rationale, setRationale] = useState("");
  const submitReasonId = useId();

  const wasOpenRef = useRef(false);
  const staleBannerSnapshotRef = useRef<HTMLButtonElement>(null);
  const requestRef = useRef<RequestTracker | undefined>(undefined);

  useEffect(() => {
    if (formOpen && !wasOpenRef.current) {
      requestRef.current = { id: createRequestId(), attempts: 0 };
      setSelectedDisposition(null);
      setRationale("");
    }
    wasOpenRef.current = formOpen;
  }, [formOpen]);

  useEffect(() => {
    requestRef.current = undefined;
  }, [reloadGeneration]);

  useEffect(() => {
    if (resetGeneration === 0) return;
    requestRef.current = undefined;
    setRationale("");
    onCloseForm();
  }, [resetGeneration, onCloseForm]);

  const isReviewer = role === "reviewer";
  const hasText = formOpen && rationale.trim() !== "";
  const unsaved = useUnsavedText(hasText, t("dispositionRationale"), { isSaving: hasText && busy });
  const hasCurrentRevisionDisposition = review.disposition !== "pending_review";
  const engagementReviews: readonly EngagementCheckReview[] = review.engagementReviews ?? [];
  const submitReason = selectedDisposition === null
    ? t("chooseADisposition")
    : !rationale.trim() ? t("addARationaleBeforeSavingADisposition") : undefined;

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = rationale.trim();
    if (!trimmed || busy || selectedDisposition === null) return;
    const tracker = nextAttempt(requestRef);
    const outcome = await onSubmitDisposition(selectedDisposition, trimmed, tracker, () => {
      requestRef.current = undefined;
      setRationale("");
      onCloseForm();
    });
    if (outcome === "applied") {
      window.requestAnimationFrame(() => triggerRef.current?.focus());
    }
  }

  return (
    <>
      {unsaved.dialog}
      {review.currentDisposition
        && review.currentDisposition.evidenceRevisionDigest !== review.evidenceRevisionDigest && (
        <Banner
          status="warning"
          role="status"
          title={t("evidenceRevisionChangedSinceLastDisposition")}
          description={t("thePriorDispositionAppliesToAnEarlierRevision")}
          endContent={
            <Button
              ref={staleBannerSnapshotRef}
              label={
                inspectedDigest === review.currentDisposition.evidenceRevisionDigest
                  ? t("hideSnapshot")
                  : t("inspectPriorSnapshot")
              }
              aria-expanded={inspectedDigest === review.currentDisposition.evidenceRevisionDigest}
              variant="secondary"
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
          <MetadataListItem label={t("dispositionRecorded")}>
            <CheckTimestamp value={review.currentDisposition.recordedAt} />
          </MetadataListItem>
          <MetadataListItem label={t("reviewer")}>
            {people(review.currentDisposition.reviewer)}
          </MetadataListItem>
        </Facts>
      )}

      {review.currentDisposition ? (
        <TightStack>
          <Text as="span" type="label">
            {t("recordedRationale", { revision: formatCount(review.currentDisposition.revisionNumber) })}
          </Text>
          <WrittenText as="p">
            {review.currentDisposition.rationale}
          </WrittenText>
        </TightStack>
      ) : !isReviewer && engagementReviews.length === 0 && (
        <Text as="p" color="secondary">{t("awaitingReviewByAnExternalAuditor")}</Text>
      )}

      {!isReviewer && engagementReviews.length > 0 && (
        <Rows aria-label={t("auditEngagementReviews")}>
          {engagementReviews.map((entry) => (
            <ListItem
              key={`${entry.engagementId}:${entry.evidenceRevisionDigest}`}
              align="start"
              label={
                <InlineRow>
                  <TextLink
                    href={pinnedCheckEngagementHref(entry.engagementId, review.checkId, entry.evidenceRevisionDigest)}
                  >
                    {entry.engagementTitle}
                  </TextLink>
                  {entry.disposition && <DispositionText disposition={entry.disposition.disposition} />}
                </InlineRow>
              }
              description={
                <TightStack>
                  {entry.disposition && (
                    <>
                      <InlineFacts
                        items={[
                          people(entry.disposition.reviewer),
                          <CheckTimestamp value={entry.disposition.recordedAt} />,
                          !entry.matchesCurrentRevision && t("recordedOnAnEarlierRevision"),
                        ]}
                      />
                      {entry.disposition.rationale && <WrittenText>{entry.disposition.rationale}</WrittenText>}
                    </>
                  )}
                  {!entry.disposition && !entry.matchesCurrentRevision && (
                    <Text type="supporting" color="secondary">{t("recordedOnAnEarlierRevision")}</Text>
                  )}
                  {entry.followUps.length > 0 && (
                    <IndentedRow>
                      <Rows kind="log" aria-label={t("followUpsIn", { title: entry.engagementTitle })}>
                        {entry.followUps.map((followUp) => {
                          const author = people(followUp.author);
                          const metaTitle = [author, formatDateTime(followUp.recordedAt)].filter(Boolean).join(" · ");
                          return (
                            <ListRow
                              key={followUp.id}
                              title={<FollowUpTurnStateText state={followUp.turnState} />}
                              href={engagementHref({
                                engagementId: entry.engagementId,
                                section: "feedback",
                                followUpId: followUp.id,
                              })}
                              activateHint={followUp.turnState === "waiting_on_operator" ? t("respondInEngagement") : t("openThread")}
                              meta={(
                                <InlineFacts
                                  items={[
                                    author,
                                    <CheckTimestamp value={followUp.recordedAt} />,
                                  ]}
                                />
                              )}
                              metaTitle={metaTitle}
                              body={followUp.prompt ? <WrittenText>{followUp.prompt}</WrittenText> : undefined}
                            />
                          );
                        })}
                      </Rows>
                    </IndentedRow>
                  )}
                </TightStack>
              }
            />
          ))}
        </Rows>
      )}

      {isReviewer ? (
        formOpen ? (
          <form onSubmit={(event) => void handleSubmit(event)}>
            <ContentStack>
              <FormLayout defaultOptionality="required">
                <RadioList
                  label={t("independentDisposition")}
                  labelTooltip={dispositionScope()}
                  value={selectedDisposition ?? ""}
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
                <MessagePicker value={rationale} onChange={setRationale} busy={busy} limit={TEXT_MAX} />
                <TextArea
                  label={t("dispositionRationale")}
                  value={rationale}
                  onChange={setRationale}
                  rows={3}
                  maxLength={TEXT_MAX}
                  isRequired
                  isDisabled={busy}
                />
              </FormLayout>
              <TightStack>
                {submitReason && (
                  <Text id={submitReasonId} type="supporting" color="secondary" role="status">{submitReason}</Text>
                )}
                <Actions stretchBelow="narrow">
                  <Button
                    type="submit"
                    label={hasCurrentRevisionDisposition ? t("saveRevisedDisposition") : t("saveDisposition")}
                    isLoading={busy}
                    isDisabled={Boolean(submitReason) || busy}
                    aria-describedby={submitReason ? submitReasonId : undefined}
                  />
                  <Button
                    label={t("cancel")}
                    variant="ghost"
                    isDisabled={busy}
                    onClick={() => {
                      requestRef.current = undefined;
                      onCloseForm();
                      window.requestAnimationFrame(() => triggerRef.current?.focus());
                    }}
                  />
                </Actions>
              </TightStack>
            </ContentStack>
          </form>
        ) : null
      ) : engagementReviews.length === 0 ? (
        <Text as="p" color="secondary">{t("readOnlyForOperators")}</Text>
      ) : null}
    </>
  );
}
