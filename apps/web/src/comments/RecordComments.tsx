import { useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import { formatCount } from "../ui/format";
import { Button } from "@astryxdesign/core/Button";
import {
  ChatComposer,
  ChatComposerInput,
  type ChatComposerInputHandle,
  type ChatComposerToken,
  type ChatComposerTrigger,
} from "@astryxdesign/core/Chat";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { createStaticSource } from "@astryxdesign/core/Typeahead";
import { Fragment, type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { acceptedFiles, formatBytes } from "../evidence-documents/transport";
import { MemberPerson, signedInPersonLabel } from "../people/useMemberPeople";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { createRequestId } from "../shared/requestId";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Actions, DividerRow, DividerRows, EmptyState, FoldedRows, InlineFacts, InlineRow, MessageEntry, PageFailure, Region, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { useUnsavedText } from "../ui/overlay/useUnsavedText";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import {
  useAddComment,
  useAttachCommentFiles,
  useChangeThreadResolution,
  useCommentThread,
  useDeleteComment,
  useEditComment,
  useMarkMentionDone,
} from "./queries";
import {
  COMMENT_MAX,
  commentFileHref,
  CommentsScopeError,
  commentParts,
  draftParts,
  draftToComment,
  MENTIONS_MAX,
  mentionToken,
  type CommentPerson,
  type CommentThread,
  type RecordComment,
  type RecordKind,
} from "./transport";
import { fileScanRefusal } from "../shared/fileScan";

/** Why some files did not attach to a comment that was added; the comment stays either way. */
function attachFailure(names: readonly string[], failure: unknown): string {
  const which = names.length === 1 ? names[0] : translate("recordComments.files", { count: names.length, value: inlineCount(names.length) });
  const code = apiErrorCode(failure);
  if (code === "document_type_not_allowed") return translate("recordComments.wrongType", { files: which });
  if (code === "document_too_large") return translate("recordComments.tooLarge", { files: which });
  if (code === "document_storage_unavailable") return translate("recordComments.noStorage", { files: which });
  const refused = fileScanRefusal(failure);
  if (refused) return translate("recordComments.scanRefused", { files: which, reason: refused });
  return translate("recordComments.attachFailed", { files: which });
}

/** A comment that was not sent: the composer it goes back into (`reply`, the thread replied to, or null for a new thread) and its draft. */
type Unsent = { reply: string | null; value: string };

/** What a record of each kind is called in a sentence. */
const recordNouns: Record<RecordKind, string> = {
  get control() { return translate("recordComments.control"); },
  get policy() { return translate("recordComments.policy"); },
  get risk() { return translate("recordComments.risk"); },
  get evidence_request() { return translate("recordComments.evidenceRequest"); },
  get vendor() { return translate("recordComments.vendor"); },
};

function personName(person: CommentPerson): string {
  return person.displayName || translate("recordComments.aMember");
}

function mentionName(person: CommentPerson): string {
  return person.displayName || translate("recordComments.unnamedMember");
}

/** The chip a mention is in a composer: the member's name, carrying the token the draft sends. */
function mentionChip(id: string, name: string): ChatComposerToken {
  return { value: mentionToken(id), label: `@${name}`, variant: "blue" };
}

function CommentText({ comment, isMuted }: { comment: RecordComment; isMuted: boolean }) {
  return (
    <WrittenText as="p" color={isMuted ? "secondary" : undefined}>
      {commentParts(comment).map((part, index) => (part.mention
        ? <Text key={index} as="span" weight="semibold" color="accent">{part.text}</Text>
        : <Fragment key={index}>{part.text}</Fragment>))}
    </WrittenText>
  );
}

/** What the author can do to their own comment: edit it while its thread is open, and delete it. */
type OwnCommentActions = {
  /** Null while the comment cannot be edited: its thread is resolved. */
  onEdit: ((comment: RecordComment) => void) | null;
  onDelete: (comment: RecordComment) => void;
};

function CommentEntry({
  access,
  comment,
  isMuted = false,
  busy,
  editor,
  own,
  replies,
  onDone,
}: {
  access: WorkspaceAccess;
  comment: RecordComment;
  /** A comment in a resolved thread reads in secondary ink. */
  isMuted?: boolean;
  busy: boolean;
  /** The box the author edits the comment in, in place of its text, while they edit it. */
  editor: ReactNode;
  /** Edit and delete, for a member who takes part and wrote the comment. */
  own: OwnCommentActions | null;
  /** What follows the comment in its thread: the replies, who resolved it, and the thread's buttons. */
  replies?: ReactNode;
  onDone: (comment: RecordComment) => void;
}) {
  const { t } = useTranslation("people");
  const isOwn = comment.author.id === access.memberId;
  if (comment.deleted) {
    return (
      <MessageEntry head={<Text color="secondary">{t("recordComments.thisCommentWasDeleted")}</Text>} replies={replies}>
        {null}
      </MessageEntry>
    );
  }
  const menu = own && !editor && [
    ...(own.onEdit ? [{ label: t("recordComments.edit"), onClick: () => own.onEdit?.(comment) }, { type: "divider" as const }] : []),
    { label: t("recordComments.delete"), variant: "destructive" as const, onClick: () => own.onDelete(comment) },
  ];
  return (
    <MessageEntry
      writer={comment.author.displayName || undefined}
      head={(
        <MemberPerson
          person={comment.author}
          markers={isOwn ? signedInPersonLabel() : undefined}
          secondary={comment.editedAt
            ? <InlineFacts items={[<DateText key="at" value={comment.createdAt} withTime />, t("recordComments.edited")]} />
            : <DateText value={comment.createdAt} withTime />}
          inline
          hideAvatar
        />
      )}
      end={(comment.mentionOpen || menu) && (
        <>
          {comment.mentionOpen && (
            <>
              <Text type="supporting" color="secondary">{t("recordComments.mentionsYou")}</Text>
              <Button label={t("recordComments.markDone")} variant="ghost" isDisabled={busy} onClick={() => onDone(comment)} />
            </>
          )}
          {menu && <MoreMenu alignment="end" label={t("recordComments.actionsForYourComment")} isDisabled={busy} items={menu} />}
        </>
      )}
      replies={replies}
    >
      {editor ?? <CommentText comment={comment} isMuted={isMuted} />}
      {comment.files.map((file) => (
        <Text key={file.id} type="supporting" color="secondary">
          <Link href={commentFileHref(comment.id, file.id)} download={file.fileName}><bdi>{file.fileName}</bdi></Link>
          {` ${formatBytes(file.sizeBytes)}`}
        </Text>
      ))}
    </MessageEntry>
  );
}

/**
 * One thread: the comment that opened it, its replies under its text, who resolved it, and for a member who takes
 * part, Reply and Resolve while it is open or Reopen once it is resolved. A resolved thread reads quieter, its text in
 * secondary ink; the list keeps resolved threads folded away, so here its replies show in full.
 */
function ThreadEntry({
  access,
  thread,
  canComment,
  busy,
  replyComposer,
  editorFor,
  own,
  onDone,
  onReply,
  onResolution,
}: {
  access: WorkspaceAccess;
  thread: CommentThread;
  canComment: boolean;
  busy: boolean;
  /** The reply composer, while the member writes a reply in this thread. */
  replyComposer: ReactNode;
  /** The edit box of a comment in this thread, while the member edits it. */
  editorFor: (comment: RecordComment) => ReactNode;
  own: OwnCommentActions | null;
  onDone: (comment: RecordComment) => void;
  onReply: () => void;
  onResolution: (change: "resolve" | "reopen") => void;
}) {
  const { t } = useTranslation("people");
  const { resolution } = thread;
  const resolved = resolution !== null;
  const ownActions = (comment: RecordComment) => (own && comment.author.id === access.memberId
    ? { ...own, onEdit: resolved ? null : own.onEdit }
    : null);
  const replies = thread.replies.length > 0 && (
    <DividerRows as="ol" aria-label={t("recordComments.replies", { person: personName(thread.comment.author) })}>
      {thread.replies.map((reply) => (
        <DividerRow key={reply.id} aria-label={t("recordComments.replyBy", { person: personName(reply.author) })}>
          <CommentEntry
            access={access}
            comment={reply}
            isMuted={resolved}
            busy={busy}
            editor={editorFor(reply)}
            own={ownActions(reply)}
            onDone={onDone}
          />
        </DividerRow>
      ))}
    </DividerRows>
  );
  const rest = (
    <>
      {replies}
      {resolution && (
        <InlineRow>
          <Text type="supporting" color="secondary">{t("recordComments.resolvedBy")}</Text>
          <MemberPerson
            person={resolution.by}
            markers={resolution.by.id === access.memberId ? signedInPersonLabel() : undefined}
            secondary={<DateText value={resolution.at} withTime />}
            size="supporting"
            inline
          />
        </InlineRow>
      )}
      {canComment && !replyComposer && (
        <Actions isFlush>
          {resolution === null && <Button label={t("recordComments.reply")} variant="ghost" isDisabled={busy} onClick={onReply} />}
          {resolution === null
            ? <Button label={t("recordComments.resolve")} variant="ghost" isDisabled={busy} onClick={() => onResolution("resolve")} />
            : <Button label={t("recordComments.reopen")} variant="ghost" isDisabled={busy} onClick={() => onResolution("reopen")} />}
        </Actions>
      )}
      {replyComposer}
    </>
  );
  return (
    <CommentEntry
      access={access}
      comment={thread.comment}
      isMuted={resolved}
      busy={busy}
      editor={editorFor(thread.comment)}
      own={ownActions(thread.comment)}
      replies={rest}
      onDone={onDone}
    />
  );
}

/**
 * The comments on a record (DESIGN.md pattern 1, a record tab): its threads oldest first, each with its replies,
 * then a composer where typing @ mentions a member who may read the record. A mention asks that member in My work
 * until they reply here, mark it done, or the thread is resolved. Resolved threads are hidden by default: they wait
 * behind one trigger at the end of the list, stay readable there and name who resolved them. A reviewer reads the
 * threads and takes no part.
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
  const { t } = useTranslation("people");
  const thread = useCommentThread(access, kind, recordId);
  const add = useAddComment(access, kind, recordId);
  const attach = useAttachCommentFiles(access, kind, recordId);
  const [attachments, setAttachments] = useState<File[]>([]);
  const done = useMarkMentionDone(access, kind, recordId);
  const resolution = useChangeThreadResolution(access, kind, recordId);
  const edit = useEditComment(access, kind, recordId);
  const remove = useDeleteComment(access, kind, recordId);
  const toast = useActionToast();
  // The comment being edited and the box's text; `fill` holds text that still has to be put into the box, which takes
  // text only through its input: when the box opens, and after a save that failed emptied it.
  const [editing, setEditing] = useState<{ id: string; saved: string; value: string; error: string; fill: string | null } | null>(null);
  const editInput = useRef<ChatComposerInputHandle>(null);
  const [deleting, setDeleting] = useState<RecordComment | null>(null);
  const [deleteError, setDeleteError] = useState("");
  const composer = useRef<ChatComposerInputHandle>(null);
  const replyInput = useRef<ChatComposerInputHandle>(null);
  const [draft, setDraft] = useState("");
  const [error, setError] = useState("");
  const [replyTo, setReplyTo] = useState<string | null>(null);
  const [replyDraft, setReplyDraft] = useState("");
  const [replyError, setReplyError] = useState("");
  // The text of each comment that was not sent, waiting to go back into its composer, which emptied itself on submit:
  // one per composer (the new-thread box, or a thread's reply box), so a later failure never drops an earlier one.
  const [unsent, setUnsent] = useState<readonly Unsent[]>([]);
  const holdUnsent = useCallback((entry: Unsent) => {
    setUnsent((held) => [...held.filter((other) => other.reply !== entry.reply), entry]);
  }, []);
  /** From the press of Send until its text is saved or back in its box, which the composer empties at once. */
  const [sending, setSending] = useState(false);
  const requestId = useRef<{ draft: string; replyTo: string | null; id: string } | null>(null);
  const controller = useRef<AbortController | null>(null);
  // The files of a comment that was just added upload on their own signal, so a reply or an edit sent meanwhile never
  // stops them; the composer they were picked in waits for them and gets the focus back when they are done.
  const upload = useRef<AbortController | null>(null);
  const refocusAfterUpload = useRef(false);

  useEffect(() => () => {
    controller.current?.abort();
    upload.current?.abort();
  }, []);
  useEffect(() => {
    if (attach.isPending || !refocusAfterUpload.current) return;
    refocusAfterUpload.current = false;
    if (document.activeElement === null || document.activeElement === document.body) composer.current?.focus();
  }, [attach.isPending]);
  useEffect(() => {
    if (replyTo !== null) replyInput.current?.focus();
  }, [replyTo]);

  const failure = thread.error;
  useEffect(() => {
    if (failure instanceof CommentsScopeError || isAuthError(failure)) onAccessError?.(failure);
  }, [failure, onAccessError]);

  const pages = thread.data?.pages ?? [];
  const first = pages[0];
  const mentionable: CommentPerson[] = useMemo(() => first?.mentionable ?? [], [first]);
  const openThreads = first?.openThreads;
  const canComment = first?.canComment ?? false;
  const fileLimits = first?.fileLimits ?? null;
  // Pages arrive newest first; the conversation reads oldest first.
  const threads = useMemo(() => pages.flatMap((page) => page.threads).reverse(), [pages]);
  const openList = useMemo(() => threads.filter((entry) => entry.resolution === null), [threads]);
  const resolvedList = useMemo(() => threads.filter((entry) => entry.resolution !== null), [threads]);
  const [showResolved, setShowResolved] = useState(false);
  // Resolved threads are folded away, so a page of them shows nothing: read on until every open thread is on screen.
  const { hasNextPage, isFetchingNextPage, isFetchNextPageError, fetchNextPage } = thread;
  useEffect(() => {
    if (hasNextPage && !isFetchingNextPage && !isFetchNextPageError && openThreads !== undefined && openList.length < openThreads) {
      void fetchNextPage();
    }
  }, [hasNextPage, isFetchingNextPage, isFetchNextPageError, openThreads, openList.length, fetchNextPage]);
  const replyOpen = replyTo !== null && threads.some((entry) => entry.comment.id === replyTo && entry.resolution === null);
  const noun = recordNouns[kind];
  const busy = done.isPending || resolution.isPending || add.isPending || attach.isPending || edit.isPending || remove.isPending;

  // A reply box that left the screen holding text (its thread was resolved by someone else) hands the text back as
  // unsent: a box takes text only through its input, where a mention is a chip, never as the stored `<@member-id>`.
  useEffect(() => {
    if (replyTo === null || replyOpen || replyDraft === "") return;
    holdUnsent({ reply: replyTo, value: replyDraft });
    setReplyDraft("");
  }, [replyTo, replyOpen, replyDraft, holdUnsent]);

  // Puts the unsent text back once its composer can be edited again, each mention as the chip it was. A reply box that
  // is not on the screen takes it when it returns, so this runs again when it does (`replyOpen`).
  useEffect(() => {
    if (add.isPending) return;
    const inputFor = (entry: Unsent) => entry.reply === null
      ? composer.current
      : replyOpen && replyTo === entry.reply ? replyInput.current : null;
    const entry = unsent.find((held) => inputFor(held) !== null);
    const input = entry ? inputFor(entry) : null;
    if (!entry || !input) return;
    setUnsent((held) => held.filter((other) => other !== entry));
    input.focus();
    let afterMention = false;
    for (const part of draftParts(entry.value, mentionable)) {
      if ("mention" in part) {
        input.insertToken(mentionChip(part.mention.id, mentionName(part.mention)));
        afterMention = true;
        continue;
      }
      // A chip is followed by a no-break space the composer adds itself.
      const text = afterMention ? part.text.replace(/^\u00a0/, "") : part.text;
      afterMention = false;
      if (text) input.insertText(text);
    }
  }, [unsent, add.isPending, mentionable, replyOpen, replyTo]);

  useEffect(() => {
    if (editing?.fill == null || edit.isPending || !editInput.current) return;
    const input = editInput.current;
    const text = editing.fill;
    setEditing((current) => (current ? { ...current, fill: null } : current));
    input.focus();
    input.insertText(text);
  }, [editing, edit.isPending]);

  const triggers: ChatComposerTrigger[] = useMemo(() => [{
    character: "@",
    hasMultiWordQuery: true,
    menuLabel: t("recordComments.mentionMenu", { noun }),
    emptySearchText: t("recordComments.mentionEmpty", { noun }),
    searchSource: createStaticSource(mentionable.map((person) => ({ id: person.id, label: mentionName(person) }))),
    onSelect: (item) => mentionChip(item.id, item.label),
  }], [mentionable, noun, t]);

  const unsaved = useUnsavedText(
    // The composer empties itself as it submits, so a comment on its way counts too.
    sending || [draft, replyDraft, ...unsent.map((entry) => entry.value)].some((text) => text.trim() !== "")
      // An edit that failed to save waits in `fill` until the composer has taken it back.
      || (editing !== null && (editing.fill ?? editing.value) !== "" && (editing.fill ?? editing.value) !== editing.saved),
    t("recordComments.comments"),
    { isSaving: sending },
  );

  function refused(failure: unknown): boolean {
    if (isAuthError(failure)) stopUnlessDeferred(() => onAccessError?.(failure));
    else if (failure instanceof CommentsScopeError) onAccessError?.(failure);
    else return false;
    return true;
  }

  async function submit(value: string, reply: string | null) {
    const showError = reply === null ? setError : setReplyError;
    if (add.isPending) return;
    const { body, mentionMemberIds, droppedMentions } = draftToComment(value, mentionable);
    // The composer empties itself as it submits, so a comment that is not sent puts its text back.
    const keep = () => holdUnsent({ reply, value });
    // A mention of someone who can no longer read the record is never sent as a blank: the text stays and says so.
    if (droppedMentions > 0) {
      keep();
      showError(translate("recordComments.mentionDenied", { noun }));
      return;
    }
    if (!body) return;
    if (codePointLength(body) > COMMENT_MAX) {
      keep();
      showError(translate("recordComments.lengthLimit", { value: formatCount(COMMENT_MAX) }));
      return;
    }
    if (mentionMemberIds.length > MENTIONS_MAX) {
      keep();
      showError(translate("recordComments.mentionLimit", { value: inlineCount(MENTIONS_MAX) }));
      return;
    }
    // A retry of the same draft reuses its request ID, so a comment saved before a lost answer is not added twice.
    if (requestId.current?.draft !== value || requestId.current.replyTo !== reply) {
      requestId.current = { draft: value, replyTo: reply, id: createRequestId("comment") };
    }
    controller.current?.abort();
    controller.current = new AbortController();
    showError("");
    toast.clearFailures();
    const files = reply === null && fileLimits !== null ? attachments : [];
    let saved: RecordComment;
    setSending(true);
    try {
      saved = await add.mutateAsync({
        body,
        mentionMemberIds,
        requestId: requestId.current.id,
        replyToId: reply,
        signal: controller.current.signal,
      });
    } catch (failure: unknown) {
      if (controller.current.signal.aborted) return;
      keep();
      if (refused(failure)) return;
      const code = apiErrorCode(failure);
      if (code === "comment_thread_resolved") {
        // The refetch shows the thread resolved, which hides the reply composer, so the message goes in a toast.
        void thread.refetch();
        toast.failed(translate("recordComments.resolvedReply"));
      } else if (code === "mention_not_readable") {
        showError(translate("recordComments.mentionDenied", { noun }));
      } else {
        toast.failed(translate("recordComments.addFailed"));
      }
      return;
    } finally {
      setSending(false);
    }
    requestId.current = null;
    if (reply === null) {
      setDraft("");
      setAttachments([]);
      composer.current?.focus();
    } else {
      setReplyDraft("");
      setReplyTo(null);
    }
    const added = reply === null ? translate("recordComments.commentAdded") : translate("recordComments.replyAdded");
    toast.done(mentionMemberIds.length > 0 ? translate("recordComments.notified", { count: mentionMemberIds.length, added, value: inlineCount(mentionMemberIds.length) }) : added);
    if (files.length > 0) await attachFiles(saved, files);
  }

  async function attachFiles(comment: RecordComment, files: readonly File[]) {
    upload.current = new AbortController();
    const { signal } = upload.current;
    refocusAfterUpload.current = true;
    try {
      const result = await attach.mutateAsync({ comment, files, signal });
      if (result.failed.length > 0 && !refused(result.failure)) toast.failed(attachFailure(result.failed, result.failure));
    } catch (failure: unknown) {
      if (signal.aborted || refused(failure)) return;
      toast.failed(attachFailure(files.map((file) => file.name), failure));
    }
  }

  async function markDone(comment: RecordComment) {
    controller.current?.abort();
    controller.current = new AbortController();
    try {
      await done.mutateAsync({ commentId: comment.id, signal: controller.current.signal });
      toast.done(translate("recordComments.mentionMarkedDone"));
    } catch (failure: unknown) {
      if (controller.current.signal.aborted || refused(failure)) return;
      toast.failed(translate("recordComments.mentionFailed"));
    }
  }

  async function changeResolution(target: CommentThread, change: "resolve" | "reopen") {
    controller.current?.abort();
    controller.current = new AbortController();
    try {
      await resolution.mutateAsync({ commentId: target.comment.id, change, signal: controller.current.signal });
      toast.done(change === "resolve" ? translate("recordComments.threadResolved") : translate("recordComments.threadReopened"));
    } catch (failure: unknown) {
      if (controller.current.signal.aborted || refused(failure)) return;
      toast.failed(change === "resolve" ? translate("recordComments.couldNotResolveTheThreadTryAgain") : translate("recordComments.couldNotReopenTheThreadTryAgain"));
    }
  }

  async function saveEdit(comment: RecordComment, value: string) {
    if (edit.isPending) return;
    const body = value.trim();
    // The edit box empties itself as it submits, so a change that is not saved puts its text back.
    const keep = (error: string) => setEditing({ id: comment.id, saved: comment.body, value: "", error, fill: value });
    if (!body) {
      keep(translate("recordComments.emptyComment"));
      return;
    }
    if (codePointLength(body) > COMMENT_MAX) {
      keep(translate("recordComments.lengthLimit", { value: formatCount(COMMENT_MAX) }));
      return;
    }
    controller.current?.abort();
    controller.current = new AbortController();
    toast.clearFailures();
    setSending(true);
    try {
      await edit.mutateAsync({ commentId: comment.id, body, signal: controller.current.signal });
      setEditing(null);
      toast.done(translate("recordComments.commentSaved"));
    } catch (failure: unknown) {
      if (controller.current.signal.aborted) return;
      if (refused(failure)) {
        keep("");
        return;
      }
      if (apiErrorCode(failure) === "comment_thread_resolved") {
        setEditing(null);
        void thread.refetch();
        toast.failed(translate("recordComments.resolvedEdit"));
        return;
      }
      keep("");
      toast.failed(translate("recordComments.saveFailed"));
    } finally {
      setSending(false);
    }
  }

  async function confirmDelete(comment: RecordComment) {
    controller.current?.abort();
    controller.current = new AbortController();
    setDeleteError("");
    try {
      await remove.mutateAsync({ commentId: comment.id, signal: controller.current.signal });
      setDeleting(null);
      if (editing?.id === comment.id) setEditing(null);
      toast.done(translate("recordComments.commentDeleted"));
    } catch (failure: unknown) {
      if (controller.current.signal.aborted || refused(failure)) return;
      setDeleteError(translate("recordComments.couldNotDeleteTheCommentTryAgain"));
    }
  }

  const own: OwnCommentActions | null = canComment
    ? {
        onEdit: (comment) => setEditing({ id: comment.id, saved: comment.body, value: "", error: "", fill: comment.body }),
        onDelete: (comment) => {
          setDeleteError("");
          setDeleting(comment);
        },
      }
    : null;

  const editorFor = (comment: RecordComment): ReactNode => (editing?.id === comment.id ? (
    <TightStack>
      <ChatComposer
        onSubmit={(value) => void saveEdit(comment, value)}
        value={editing.value}
        onChange={(value) => setEditing((current) => (current ? { ...current, value } : current))}
        isDisabled={edit.isPending}
        elevation="none"
        input={(
          <ChatComposerInput
            handleRef={editInput}
            label={t("recordComments.editYourComment")}
            hasHistory={false}
            pasteAsToken={false}
            maxRows={10}
          />
        )}
        status={editing.error ? { type: "error", message: editing.error } : undefined}
      />
      <Actions isFlush>
        <Button label={t("recordComments.cancelEditing")} variant="ghost" isDisabled={edit.isPending} onClick={() => setEditing(null)} />
      </Actions>
    </TightStack>
  ) : null);

  function openReply(target: CommentThread) {
    // Another thread's reply box closes, so text it held back is dropped; the new-thread box keeps its own.
    setUnsent((held) => held.filter((entry) => entry.reply === null || entry.reply === target.comment.id));
    setReplyTo(target.comment.id);
    setReplyDraft("");
    setReplyError("");
  }

  const threadComposer = (
    <ChatComposer
      onSubmit={(value) => void submit(value, null)}
      value={draft}
      onChange={setDraft}
      isDisabled={add.isPending || attach.isPending}
      elevation="none"
      footerActions={fileLimits && (
        <FileInput
          label={t("recordComments.attachFiles")}
          isLabelHidden
          placeholder={t("recordComments.attachFiles")}
          isMultiple
          accept={acceptedFiles(fileLimits)}
          maxSize={fileLimits.maxBytes}
          value={attachments}
          isDisabled={add.isPending || attach.isPending}
          onChange={(next) => setAttachments(next === null ? [] : Array.isArray(next) ? next : [next])}
        />
      )}
      input={(
        <ChatComposerInput
          handleRef={composer}
          label={t("recordComments.commentOn", { noun })}
          placeholder={t("recordComments.startAThreadTypeToMentionSomeone")}
          triggers={triggers}
          hasHistory={false}
          pasteAsToken={false}
          maxRows={10}
        />
      )}
      status={error ? { type: "error", message: error } : undefined}
    />
  );
  const composerBlock = kind === "vendor" ? (
    <TightStack>
      {threadComposer}
      <Text type="supporting" color="secondary">
        {t("recordComments.reviewerAccess")}
      </Text>
    </TightStack>
  ) : threadComposer;

  const replyBlock = (target: CommentThread) => (
    <TightStack>
      <ChatComposer
        onSubmit={(value) => void submit(value, target.comment.id)}
        value={replyDraft}
        onChange={setReplyDraft}
        isDisabled={add.isPending}
        elevation="none"
        input={(
          <ChatComposerInput
            handleRef={replyInput}
            label={t("recordComments.replyTo", { person: personName(target.comment.author) })}
            placeholder={t("recordComments.replyTypeToMentionSomeone")}
            triggers={triggers}
            hasHistory={false}
            pasteAsToken={false}
            maxRows={10}
          />
        )}
        status={replyError ? { type: "error", message: replyError } : undefined}
      />
      <Actions isFlush>
        <Button label={t("recordComments.cancelReply")} variant="ghost" isDisabled={add.isPending} onClick={() => {
          setUnsent((held) => held.filter((entry) => entry.reply === null));
          setReplyTo(null);
        }} />
      </Actions>
    </TightStack>
  );

  const threadRow = (entry: CommentThread) => (
    <DividerRow
      key={entry.comment.id}
      aria-label={t(entry.resolution ? "recordComments.resolvedByAuthor" : "recordComments.startedBy", { person: personName(entry.comment.author) })}
    >
      <ThreadEntry
        access={access}
        thread={entry}
        canComment={canComment}
        busy={busy}
        replyComposer={replyTo === entry.comment.id && entry.resolution === null ? replyBlock(entry) : null}
        editorFor={editorFor}
        own={own}
        onDone={(comment) => void markDone(comment)}
        onReply={() => openReply(entry)}
        onResolution={(change) => void changeResolution(entry, change)}
      />
    </DividerRow>
  );

  return (
    <Region
      title={t("recordComments.comments")}
      headingId="record-comments-heading"
      meta={openThreads !== undefined && openThreads > 0 ? t("recordComments.open", { value: inlineCount(openThreads) }) : undefined}
      description={canComment || !first
        ? t("recordComments.instructions", { noun })
        : t("recordComments.readOnly", { noun })}
    >
      {!first ? (
        thread.status === "pending" ? (
          <RegionSkeleton label={t("recordComments.loadingComments")} rows={2} />
        ) : (
          <PageFailure kind="load" title={t("recordComments.couldNotLoadComments")} onRetry={() => void thread.refetch()} isRetrying={thread.isFetching} />
        )
      ) : (
        <>
          {thread.isFetchNextPageError ? (
            <PageFailure
              kind="load"
              title={t("recordComments.couldNotLoadEarlierComments")}
              onRetry={() => void thread.fetchNextPage()}
              isRetrying={thread.isFetchingNextPage}
            />
          ) : thread.hasNextPage && (
            <Actions>
              <Button
                label={t("recordComments.showEarlierComments")}
                variant="ghost"
                isDisabled={thread.isFetchingNextPage}
                onClick={() => void thread.fetchNextPage()}
              />
            </Actions>
          )}
          {threads.length === 0 ? (
            <EmptyState variant="first-use" placement="region">
              {t("recordComments.noCommentsYet")}
            </EmptyState>
          ) : (
            <>
              {openList.length > 0 && (
                <DividerRows as="ol" aria-labelledby="record-comments-heading">
                  {openList.map(threadRow)}
                </DividerRows>
              )}
              {resolvedList.length > 0 && (
                <FoldedRows
                  // Earlier pages may hold more resolved threads, so the count shows only once every page is read.
                  label={thread.hasNextPage
                    ? t("recordComments.resolvedThreads")
                    : t("recordComments.resolvedCount", { count: resolvedList.length, value: formatCount(resolvedList.length) })}
                  isOpen={showResolved}
                  onOpenChange={setShowResolved}
                >
                  <DividerRows as="ol" aria-label={t("recordComments.resolvedThreads")}>
                    {resolvedList.map(threadRow)}
                  </DividerRows>
                </FoldedRows>
              )}
            </>
          )}
          {canComment && composerBlock}
        </>
      )}
      {unsaved.dialog}
      <ConfirmDialog
        isOpen={deleting !== null}
        onClose={() => setDeleting(null)}
        title={t("recordComments.deleteYourComment")}
        description={deleting?.replyToId === null
          ? t("recordComments.deleteWithReplies")
          : t("recordComments.deleteWithoutReplies")}
        actionLabel={t("recordComments.deleteComment")}
        isBusy={remove.isPending}
        error={deleteError || undefined}
        onConfirm={() => { if (deleting) void confirmDelete(deleting); }}
      />
    </Region>
  );
}
