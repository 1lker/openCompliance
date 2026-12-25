import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useLayoutEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, DividerRows, InlineRow, PageFailure, Region, Timeline, TimelineEntry, type TimelineEntryProps } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText, type Lifecycle } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { CitationWarning, DraftSources } from "./DraftSources";
import { ReviewDraftDrawer } from "./ReviewDraftDrawer";
import type { CheckDraft, DraftDecision, DraftEvent } from "./transport";
import { useCheckDraft, type CheckDraftController, type DraftFailure } from "./useCheckDraft";
import { Notice } from "../ui/states";

const STATUS: Record<CheckDraft["status"], Lifecycle> = {
  pending: "draft",
  approved: "approved",
  dismissed: "dismissed",
};

const ACTION: Record<DraftEvent["action"], string> = {
  generated: "drafts.generated",
  edited: "drafts.edited",
  approved: "drafts.approved",
  dismissed: "drafts.dismissed",
};

const ACTION_SIGNS: Record<DraftEvent["action"], Pick<TimelineEntryProps, "icon" | "tone">> = {
  generated: { icon: "oc:aiAssistants" },
  edited: { icon: "oc:draft" },
  approved: { icon: "oc:approved", tone: "success" },
  dismissed: { icon: "oc:dismissed" },
};

const DONE: Record<DraftDecision, string> = {
  edit: "drafts.savedRequest",
  approve: "drafts.approvedRequest",
  dismiss: "drafts.dismissedRequest",
};

const GENERATION_FAILURE: Record<DraftFailure, string> = {
  unavailable: "drafts.generationFailed",
  timed_out: "drafts.timedOut",
  changed: "drafts.changed",
  paused: "aiDraft.paused",
  unverified: "drafts.generationFailed",
  failed: "drafts.generationFailed",
};

/** Each version with who acted and when; a version's text shows where a later version replaced it. */
function DraftHistory({ draft }: { draft: CheckDraft }) {
  const { t } = useTranslation("policies-risks-checks");
  return (
    <Timeline aria-label={t("drafts.activity")}>
      {draft.history.map((event, index) => {
        const replaced = index > 0 && draft.history[index - 1]!.text !== event.text;
        return (
          <TimelineEntry
            key={event.version}
            {...ACTION_SIGNS[event.action]}
            title={t(ACTION[event.action])}
            at={<DateText value={event.recordedAt} withTime />}
            by={[<Person key="by" person={event.actor} inline />]}
          >
            {replaced && <WrittenText as="p" color="secondary">{event.text}</WrittenText>}
          </TimelineEntry>
        );
      })}
    </Timeline>
  );
}

function DraftSummary({ draft }: { draft: CheckDraft }) {
  const { t } = useTranslation("policies-risks-checks");
  return (
    <>
      <InlineRow>
        <LifecycleText kind="record" state={STATUS[draft.status]} />
        <Text type="supporting" color="secondary">{t("drafts.model", { model: draft.model })}</Text>
      </InlineRow>
      <WrittenText as="p">{draft.text}</WrittenText>
    </>
  );
}

function DraftBody({ draft }: { draft: CheckDraft }) {
  return (
    <ContentStack>
      <DraftSummary draft={draft} />
      <CitationWarning draft={draft} />
      <DraftSources draft={draft} />
      <DraftHistory draft={draft} />
    </ContentStack>
  );
}

function EarlierDrafts({ drafts }: { drafts: CheckDraft[] }) {
  const { t } = useTranslation("policies-risks-checks");
  return (
    <ContentStack>
      <Text type="label" id="earlier-drafts-heading">{t("drafts.earlier")}</Text>
      <DividerRows as="ol" aria-labelledby="earlier-drafts-heading">
        {drafts.map((draft) => (
          <ContentStack key={draft.id}>
            <DraftSummary draft={draft} />
            <DraftHistory draft={draft} />
          </ContentStack>
        ))}
      </DividerRows>
    </ContentStack>
  );
}

export function FollowUpDraft({
  access,
  checkId,
  evidenceRevisionDigest,
  controller,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  checkId: string;
  /** The evidence revision of the check shown on screen, once the review has loaded it. */
  evidenceRevisionDigest?: string;
  controller?: CheckDraftController;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const internalController = useCheckDraft(access, checkId, onAccessChange, { enabled: controller === undefined });
  const { load, busy, failure, generate, decide, retry, clearFailure } = controller ?? internalController;
  const [reviewing, setReviewing] = useState(false);
  const [generationFailed, setGenerationFailed] = useState(false);
  const opener = useRef<HTMLButtonElement>(null);
  const draftButton = useRef<HTMLButtonElement>(null);
  const wasReviewing = useRef(false);
  const toast = useActionToast();

  const state = load.kind === "ready" ? load.state : load.kind === "failed" ? load.last : undefined;
  const draft = state?.draft ?? null;
  const canDraft = state?.drafting === "available" && (!draft || draft.status !== "pending");
  const activeDraft = draft && draft.status === "pending" && reviewing ? draft : null;
  const drawerOpen = activeDraft !== null;

  useLayoutEffect(() => {
    const hadDrawer = wasReviewing.current;
    wasReviewing.current = drawerOpen;
    if (hadDrawer && !drawerOpen) {
      return focusAfterClosingModals(
        () => opener.current ?? draftButton.current ?? document.getElementById("follow-up-heading"),
      );
    }
  }, [drawerOpen]);

  async function startDraft() {
    setGenerationFailed(false);
    const done = await generate(evidenceRevisionDigest);
    setGenerationFailed(!done);
  }

  async function onDecide(decision: DraftDecision, text?: string) {
    if (await decide(decision, text)) {
      setReviewing(false);
      toast.done(t(DONE[decision]));
    }
  }

  const action = canDraft ? (
    <Button ref={draftButton} label={t("drafts.create")} variant="secondary" isLoading={busy === "generate"}
      isDisabled={busy !== null} onClick={() => void startDraft()} />
  ) : draft?.status === "pending" ? (
    <Button ref={opener} label={t("drafts.review")} variant="secondary"
      onClick={() => { clearFailure(); setReviewing(true); }} />
  ) : undefined;

  if (load.kind === "ready" && state && !draft && state.drafting === "not_configured" && state.earlier.length === 0) {
    return null;
  }

  return (
    <Region
      title={t("drafts.requestTitle")}
      level={2}
      headingId="follow-up-heading"
      isFocusTarget
      aria-busy={load.kind === "loading"}
      actions={action}
    >
      {load.kind === "loading" && (
        <RegionSkeleton label={t("drafts.loading")} rows={2} />
      )}

      {load.kind === "failed" && (
        <PageFailure
          kind="load"
          title={t("drafts.loadFailed")}
          onRetry={() => void retry()}
        />
      )}

      {generationFailed && failure && (
        <Notice status="error" title={t(GENERATION_FAILURE[failure])}
          action={<Button label={t("drafts.retry")} variant="secondary" isDisabled={busy !== null} onClick={() => void startDraft()} />} />
      )}

      {state && !draft && state.drafting === "not_configured" && (
        <NotSetUp
          capability={t("drafts.drafting")}
          consequence={t("drafts.consequence")}
          access={access}
          operatorAdvice={t("drafts.operatorAdvice")}
        />
      )}

      {state && !draft && state.drafting === "available" && (
        <Text as="p" color="secondary">
          {t("drafts.instructions")}
        </Text>
      )}

      {draft && <DraftBody draft={draft} />}

      {state && state.earlier.length > 0 && <EarlierDrafts drafts={state.earlier} />}

      <OverlayPresence value={activeDraft}>
        {(currentDraft) => (
          <ReviewDraftDrawer
            draft={currentDraft}
            isOpen
            busy={busy}
            failure={reviewing ? failure : null}
            onDecide={(decision, text) => void onDecide(decision, text)}
            onClose={() => setReviewing(false)}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}
