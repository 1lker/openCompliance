import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { ChatComposer, ChatComposerInput, type ChatComposerInputHandle, type ChatComposerTrigger } from "@astryxdesign/core/Chat";
import { Text } from "@astryxdesign/core/Text";
import { createStaticSource } from "@astryxdesign/core/Typeahead";
import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { MemberPerson, SIGNED_IN_PERSON_LABEL } from "../people/useMemberPeople";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { createRequestId } from "../shared/requestId";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Actions, DividerRow, DividerRows, EmptyState, InlineRow, PageFailure, Region, TightStack } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { useAddComment, useCommentThread, useMarkMentionDone } from "./queries";
import {
  COMMENT_MAX,
  CommentsScopeError,
  commentParts,
  draftToComment,
  MENTIONS_MAX,
  mentionToken,
  type CommentPerson,
  type RecordComment,
  type RecordKind,
} from "./transport";

/** What a record of each kind is called in a sentence. */
const recordNouns: Record<RecordKind, string> = {
  control: "control",
  policy: "policy",
  risk: "risk",
  evidence_request: "evidence request",
  vendor: "vendor",
};

function CommentText({ comment }: { comment: RecordComment }) {
  return (
    <WrittenText as="p">
      {commentParts(comment).map((part, index) => (part.mention
        ? <Text key={index} as="span" weight="semibold" color="accent">{part.text}</Text>
        : <Fragment key={index}>{part.text}</Fragment>))}
    </WrittenText>
  );
}

function CommentEntry({
  access,
  comment,
  busy,
  onDone,
}: {
  access: WorkspaceAccess;
  comment: RecordComment;
  busy: boolean;
  onDone: (comment: RecordComment) => void;
}) {
  const isOwn = comment.author.id === access.memberId;
  return (
    <TightStack>
      <InlineRow justify="between">
        <MemberPerson
          person={comment.author}
          markers={isOwn ? SIGNED_IN_PERSON_LABEL : undefined}
          secondary={<DateText value={comment.createdAt} withTime />}
          inline
        />
        {comment.mentionOpen && (
          <InlineRow>
            <Text type="supporting" color="secondary">Mentions you</Text>
            <Button label="Mark done" variant="ghost" isDisabled={busy} onClick={() => onDone(comment)} />
          </InlineRow>
        )}
      </InlineRow>
      <CommentText comment={comment} />
    </TightStack>
  );
}

/**
 * The comments on a record (DESIGN.md pattern 1, a record tab): the conversation oldest first,
 * then a composer where typing @ mentions a member who may read the record. A mention asks that
 * member in My work until they reply here or mark it done.
 */
export default function RecordComments({
  access,
  kind,
  recordId,
  onAccessError,
}: {
  access: WorkspaceAccess;
  kind: RecordKind;
  recordId: string;
  onAccessError?: (failure: unknown) => void;
}) {
  const thread = useCommentThread(access, kind, recordId);
  const add = useAddComment(access, kind, recordId);
  const done = useMarkMentionDone(access, kind, recordId);
  const toast = useActionToast();
  const composer = useRef<ChatComposerInputHandle>(null);
  const [draft, setDraft] = useState("");
  const [error, setError] = useState("");
  const requestId = useRef<{ draft: string; id: string } | null>(null);
  const controller = useRef<AbortController | null>(null);

  useEffect(() => () => controller.current?.abort(), []);

  const failure = thread.error;
  useEffect(() => {
    if (failure instanceof CommentsScopeError || isAuthError(failure)) onAccessError?.(failure);
  }, [failure, onAccessError]);

  const pages = thread.data?.pages ?? [];
  const first = pages[0];
  const mentionable: CommentPerson[] = useMemo(() => first?.mentionable ?? [], [first]);
  const total = first?.total;
  // Pages arrive newest first; the conversation reads oldest first.
  const comments = useMemo(() => pages.flatMap((page) => page.comments).reverse(), [pages]);
  const noun = recordNouns[kind];

  const triggers: ChatComposerTrigger[] = useMemo(() => [{
    character: "@",
    hasMultiWordQuery: true,
    menuLabel: "People who can read this " + noun,
    emptySearchText: "No one with access to this " + noun + " has that name",
    searchSource: createStaticSource(mentionable.map((person) => ({ id: person.id, label: person.displayName || "Unnamed member" }))),
    onSelect: (item) => ({ value: mentionToken(item.id), label: `@${item.label}`, variant: "blue" }),
  }], [mentionable, noun]);

  async function submit(value: string) {
    const { body, mentionMemberIds } = draftToComment(value, mentionable);
    if (!body || add.isPending) return;
    if (codePointLength(body) > COMMENT_MAX) {
      setError(`A comment can be at most ${COMMENT_MAX.toLocaleString("en")} characters.`);
      return;
    }
    if (mentionMemberIds.length > MENTIONS_MAX) {
      setError(`A comment can mention at most ${MENTIONS_MAX} people.`);
      return;
    }
    // A retry of the same draft reuses its request ID, so a comment saved before a lost answer is not added twice.
    if (requestId.current?.draft !== value) requestId.current = { draft: value, id: createRequestId("comment") };
    controller.current?.abort();
    controller.current = new AbortController();
    setError("");
    try {
      await add.mutateAsync({ body, mentionMemberIds, requestId: requestId.current.id, signal: controller.current.signal });
      requestId.current = null;
      setDraft("");
      toast.done(mentionMemberIds.length > 0 ? `Comment added. ${mentionMemberIds.length === 1 ? "1 person was" : `${mentionMemberIds.length} people were`} notified.` : "Comment added.");
      composer.current?.focus();
    } catch (failure: unknown) {
      if (controller.current.signal.aborted) return;
      if (failure instanceof CommentsScopeError || isAuthError(failure)) {
        onAccessError?.(failure);
        return;
      }
      setError(apiErrorCode(failure) === "mention_not_readable"
        ? `Someone you mentioned can no longer read this ${noun}. Remove the mention and try again.`
        : "Could not add your comment. Your text is kept; try again.");
    }
  }

  async function markDone(comment: RecordComment) {
    controller.current?.abort();
    controller.current = new AbortController();
    try {
      await done.mutateAsync({ commentId: comment.id, signal: controller.current.signal });
      toast.done("Mention marked done.");
    } catch (failure: unknown) {
      if (controller.current.signal.aborted) return;
      if (failure instanceof CommentsScopeError || isAuthError(failure)) {
        onAccessError?.(failure);
        return;
      }
      setError("Could not mark the mention done. Try again.");
    }
  }

  const composerBlock = (
    <ChatComposer
      onSubmit={(value) => void submit(value)}
      value={draft}
      onChange={setDraft}
      isDisabled={add.isPending}
      elevation="none"
      input={(
        <ChatComposerInput
          handleRef={composer}
          label={`Comment on this ${noun}`}
          placeholder="Add a comment. Type @ to mention someone."
          triggers={triggers}
          hasHistory={false}
          pasteAsToken={false}
          maxRows={10}
        />
      )}
      status={error ? { type: "error", message: error } : undefined}
    />
  );

  return (
    <Region
      title="Comments"
      headingId="record-comments-heading"
      meta={total !== undefined && total > 0 ? String(total) : undefined}
      description={`Ask a question or leave a note for the people who work on this ${noun}. A mention asks that person in My work and notifies them.`}
    >
      {!first ? (
        thread.status === "pending" ? (
          <RegionSkeleton label="Loading comments" rows={2} />
        ) : (
          <PageFailure kind="load" title="Could not load comments." onRetry={() => void thread.refetch()} isRetrying={thread.isFetching} />
        )
      ) : (
        <>
          {thread.hasNextPage && (
            <Actions>
              <Button
                label="Show earlier comments"
                variant="ghost"
                isDisabled={thread.isFetchingNextPage}
                onClick={() => void thread.fetchNextPage()}
              />
            </Actions>
          )}
          {thread.isFetchNextPageError && (
            <Banner status="error" title="Could not load earlier comments." />
          )}
          {comments.length === 0 ? (
            <EmptyState variant="first-use" placement="region">
              No comments yet. Type @ in the box below to mention someone who can read this {noun}.
            </EmptyState>
          ) : (
            <DividerRows as="ol" aria-labelledby="record-comments-heading">
              {comments.map((comment) => (
                <DividerRow key={comment.id} aria-label={`Comment by ${comment.author.displayName || "a member"}`}>
                  <CommentEntry access={access} comment={comment} busy={done.isPending} onDone={(entry) => void markDone(entry)} />
                </DividerRow>
              ))}
            </DividerRows>
          )}
          {composerBlock}
        </>
      )}
    </Region>
  );
}
