import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { NotSetUp } from "../ui/NotSetUp";
import { Person } from "../ui/Person";
import { formatDateTime } from "../ui/format";
import { LifecycleText, type Lifecycle } from "../ui/status/LifecycleText";
import { CitationWarning, DraftSources } from "./DraftSources";
import { ReviewDraftDrawer } from "./ReviewDraftDrawer";
import type { CheckDraft, DraftDecision, DraftEvent } from "./transport";
import { useCheckDraft, type DraftFailure } from "./useCheckDraft";
import "./check-drafts.css";
import { useActionToast } from "../ui/feedback";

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
  edit: "Follow-up request saved.",
  approve: "Follow-up request approved.",
  dismiss: "Follow-up request dismissed.",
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
    <VStack as="ol" gap={2} className="check-draft-history" aria-label="Draft activity">
      {draft.history.map((event, index) => {
        const replaced = index > 0 && draft.history[index - 1]!.text !== event.text;
        return (
          <li key={event.version}>
            <VStack gap={1}>
              <Person
                person={event.actor}
                secondary={`${ACTION[event.action]} · ${formatDateTime(event.recordedAt)}`}
              />
              {replaced && <Text as="p" color="secondary" className="check-draft-version-text">{event.text}</Text>}
            </VStack>
          </li>
        );
      })}
    </VStack>
  );
}

function DraftSummary({ draft }: { draft: CheckDraft }) {
  return (
    <>
      <HStack gap={3} wrap="wrap" vAlign="center">
        <LifecycleText kind="record" state={STATUS[draft.status]} />
        <Text type="supporting" color="secondary">{`Model ${draft.model}`}</Text>
      </HStack>
      <div className="check-draft-text">
        <Text as="p">{draft.text}</Text>
      </div>
    </>
  );
}

function DraftBody({ draft }: { draft: CheckDraft }) {
  return (
    <VStack gap={3}>
      <DraftSummary draft={draft} />
      <CitationWarning draft={draft} />
      <DraftSources draft={draft} />
      <DraftHistory draft={draft} />
    </VStack>
  );
}

function EarlierDrafts({ drafts }: { drafts: CheckDraft[] }) {
  return (
    <VStack gap={3} className="check-draft-earlier">
      <Heading level={4} id="earlier-drafts-heading">Earlier drafts</Heading>
      <VStack as="ol" gap={4} aria-labelledby="earlier-drafts-heading">
        {drafts.map((draft) => (
          <VStack as="li" gap={3} key={draft.id}>
            <DraftSummary draft={draft} />
            <DraftHistory draft={draft} />
          </VStack>
        ))}
      </VStack>
    </VStack>
  );
}

export function FollowUpDraft({
  access,
  checkId,
  evidenceRevisionDigest,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  checkId: string;
  /** The evidence revision of the check shown on screen, once the review has loaded it. */
  evidenceRevisionDigest?: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { load, busy, failure, generate, decide, retry, clearFailure } = useCheckDraft(access, checkId, onAccessChange);
  const [reviewing, setReviewing] = useState(false);
  const [generationFailed, setGenerationFailed] = useState(false);
  const opener = useRef<HTMLButtonElement>(null);
  const toast = useActionToast();

  const state = load.kind === "ready" ? load.state : load.kind === "failed" ? load.last : undefined;
  const draft = state?.draft ?? null;
  const canDraft = state?.drafting === "available" && (!draft || draft.status !== "pending");

  async function startDraft() {
    setGenerationFailed(false);
    const done = await generate(evidenceRevisionDigest);
    setGenerationFailed(!done);
  }

  async function onDecide(decision: DraftDecision, text?: string) {
    if (await decide(decision, text)) {
      setReviewing(false);
      toast.done(DONE[decision]);
      opener.current?.focus();
    }
  }

  return (
    <VStack as="section" gap={3} aria-labelledby="follow-up-heading" className="check-draft" aria-busy={load.kind === "loading"}>
      <HStack gap={3} wrap="wrap" vAlign="center" hAlign="between">
        <Heading level={3} id="follow-up-heading">Follow-up request</Heading>
        {canDraft && (
          <Button label="Draft a follow-up request" variant="secondary" isLoading={busy === "generate"}
            isDisabled={busy !== null} onClick={() => void startDraft()} />
        )}
        {draft?.status === "pending" && (
          <Button ref={opener} label="Review draft" variant="secondary"
            onClick={() => { clearFailure(); setReviewing(true); }} />
        )}
      </HStack>

      {load.kind === "loading" && (
        <VStack gap={2} role="status" aria-label="Loading follow-up request">
          <Skeleton width="min(70%, 24rem)" height="var(--spacing-4)" radius={1} />
          <Skeleton width="min(90%, 32rem)" height="var(--spacing-12)" radius={1} />
        </VStack>
      )}

      {load.kind === "failed" && (
        <Banner status="error" role="alert" title="Could not load the follow-up request."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void retry()} />} />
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
          headingLevel={4}
        />
      )}

      {state && !draft && state.drafting === "available" && (
        <Text as="p" color="secondary">
          Draft a request for the evidence this check is missing. You review the draft and the sources it cites before approving it.
        </Text>
      )}

      {draft && <DraftBody draft={draft} />}

      {state && state.earlier.length > 0 && <EarlierDrafts drafts={state.earlier} />}

      {draft && draft.status === "pending" && (
        <ReviewDraftDrawer
          draft={draft}
          isOpen={reviewing}
          busy={busy}
          failure={reviewing ? failure : null}
          onDecide={(decision, text) => void onDecide(decision, text)}
          onClose={() => { setReviewing(false); opener.current?.focus(); }}
        />
      )}
    </VStack>
  );
}
