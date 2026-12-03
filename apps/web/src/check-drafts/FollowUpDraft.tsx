import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { useToast } from "@astryxdesign/core/Toast";
import { VStack } from "@astryxdesign/core/VStack";
import { useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { Person } from "../ui/Person";
import { formatDateTime } from "../ui/format";
import { LifecycleText, type Lifecycle } from "../ui/status/LifecycleText";
import { CitationWarning, DraftSources } from "./DraftSources";
import { ReviewDraftDrawer } from "./ReviewDraftDrawer";
import type { CheckDraft, DraftDecision, DraftEvent } from "./transport";
import { useCheckDraft, type DraftFailure } from "./useCheckDraft";
import "./check-drafts.css";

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

function DraftHistory({ draft }: { draft: CheckDraft }) {
  return (
    <VStack as="ol" gap={2} className="check-draft-history" aria-label="Draft activity">
      {draft.history.map((event) => (
        <li key={event.version}>
          <Person
            person={event.actor}
            secondary={`${ACTION[event.action]} · ${formatDateTime(event.recordedAt)}`}
          />
        </li>
      ))}
    </VStack>
  );
}

function DraftBody({ draft }: { draft: CheckDraft }) {
  return (
    <VStack gap={3}>
      <HStack gap={3} wrap="wrap" vAlign="center">
        <LifecycleText state={STATUS[draft.status]} />
        <Text type="supporting" color="secondary">
          {`Model ${draft.model} · instructions ${draft.promptVersion}`}
        </Text>
      </HStack>
      <div className="check-draft-text">
        <Text as="p">{draft.text}</Text>
      </div>
      <CitationWarning draft={draft} />
      <DraftSources draft={draft} />
      <DraftHistory draft={draft} />
    </VStack>
  );
}

export function FollowUpDraft({
  access,
  checkId,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  checkId: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { load, busy, failure, generate, decide, retry, clearFailure } = useCheckDraft(access, checkId, onAccessChange);
  const [reviewing, setReviewing] = useState(false);
  const [generationFailed, setGenerationFailed] = useState(false);
  const opener = useRef<HTMLButtonElement>(null);
  const showToast = useToast();

  const state = load.kind === "ready" ? load.state : load.kind === "failed" ? load.last : undefined;
  const draft = state?.draft ?? null;
  const canDraft = state?.drafting === "available" && (!draft || draft.status !== "pending");

  async function startDraft() {
    setGenerationFailed(false);
    const done = await generate();
    setGenerationFailed(!done);
  }

  async function onDecide(decision: DraftDecision, text?: string) {
    if (await decide(decision, text)) {
      setReviewing(false);
      showToast({ body: DONE[decision], isAutoHide: true });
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
        <Text as="p" color="secondary">
          Drafting is not set up for this workspace. An administrator can connect a model provider; until then, write follow-up requests yourself.
        </Text>
      )}

      {state && !draft && state.drafting === "available" && (
        <Text as="p" color="secondary">
          Draft a request for the evidence this check is missing. You review the draft and the sources it cites before approving it.
        </Text>
      )}

      {draft && <DraftBody draft={draft} />}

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
