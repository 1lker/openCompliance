import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useLayoutEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useActionToast } from "../ui/feedback";
import { formatDateTime } from "../ui/format";
import { ContentStack, DividerRows, InlineRow, PageFailure, Region, TightStack } from "../ui/layout";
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

const STATUS: Record<CheckDraft["status"], Lifecycle> = {
  pending: "draft",
  approved: "approved",
  dismissed: "dismissed",
};

const ACTION: Record<DraftEvent["action"], string> = {
  generated: "Drafted",
  edited: "Edited",
  approved: "Approved",
  dismissed: "Dismissed",
};

const DONE: Record<DraftDecision, string> = {
  edit: "Follow-up request saved",
  approve: "Follow-up request approved",
  dismiss: "Follow-up request dismissed",
};

const GENERATION_FAILURE: Record<DraftFailure, string> = {
  unavailable: "The draft could not be created. The check result is unchanged.",
  timed_out: "The model took too long to answer. The check result is unchanged.",
  changed: "The check changed while drafting. Review the current result and draft again.",
  unverified: "The draft could not be created. The check result is unchanged.",
  failed: "The draft could not be created. The check result is unchanged.",
};

/** Each version with who acted and when; a version's text shows where a later version replaced it. */
function DraftHistory({ draft }: { draft: CheckDraft }) {
  return (
    <DividerRows as="ol" kind="log" aria-label="Draft activity">
      {draft.history.map((event, index) => {
        const replaced = index > 0 && draft.history[index - 1]!.text !== event.text;
        return (
          <TightStack key={event.version}>
            <Person
              person={event.actor}
              secondary={`${ACTION[event.action]} · ${formatDateTime(event.recordedAt)}`}
            />
            {replaced && <WrittenText as="p" color="secondary">{event.text}</WrittenText>}
          </TightStack>
        );
      })}
    </DividerRows>
  );
}

function DraftSummary({ draft }: { draft: CheckDraft }) {
  return (
    <>
      <InlineRow>
        <LifecycleText kind="record" state={STATUS[draft.status]} />
        <Text type="supporting" color="secondary">{`Model ${draft.model}`}</Text>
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
  return (
    <ContentStack>
      <Text type="label" id="earlier-drafts-heading">Earlier drafts</Text>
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
      toast.done(DONE[decision]);
    }
  }

  const action = canDraft ? (
    <Button ref={draftButton} label="Draft a follow-up request" variant="secondary" isLoading={busy === "generate"}
      isDisabled={busy !== null} onClick={() => void startDraft()} />
  ) : draft?.status === "pending" ? (
    <Button ref={opener} label="Review draft" variant="secondary"
      onClick={() => { clearFailure(); setReviewing(true); }} />
  ) : undefined;

  if (load.kind === "ready" && state && !draft && state.drafting === "not_configured" && state.earlier.length === 0) {
    return null;
  }

  return (
    <Region
      title="Follow-up request"
      level={3}
      headingId="follow-up-heading"
      isFocusTarget
      aria-busy={load.kind === "loading"}
      actions={action}
    >
      {load.kind === "loading" && (
        <RegionSkeleton label="Loading follow-up request" rows={2} />
      )}

      {load.kind === "failed" && (
        <PageFailure
          kind="load"
          title="Could not load the follow-up request."
          onRetry={() => void retry()}
        />
      )}

      {generationFailed && failure && (
        <Banner status="error" role="alert" title={GENERATION_FAILURE[failure]}
          endContent={<Button label="Retry" variant="secondary" isDisabled={busy !== null} onClick={() => void startDraft()} />} />
      )}

      {state && !draft && state.drafting === "not_configured" && (
        <NotSetUp
          capability="Follow-up drafting"
          consequence="Follow-up requests cannot be drafted for you. Write them yourself until it is set up."
          access={access}
          operatorAdvice="The administrator of the server that runs Open Compliance turns follow-up drafting on in the server configuration and restarts the server."
        />
      )}

      {state && !draft && state.drafting === "available" && (
        <Text as="p" color="secondary">
          Draft a request for the evidence this check is missing. You review the draft and the sources it cites before approving it.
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
