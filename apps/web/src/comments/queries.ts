import { useInfiniteQuery, useMutation, useQuery, useQueryClient, type InfiniteData } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { myWorkKeys } from "../my-work/queries";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { createRequestId } from "../shared/requestId";
import {
  addComment,
  attachCommentFile,
  changeThreadResolution,
  deleteComment,
  editComment,
  loadComments,
  loadOpenThreadCounts,
  markMentionDone,
  type CommentFile,
  type CommentThread,
  type RecordComment,
  type RecordComments,
  type RecordKind,
} from "./transport";

/** Query keys of record comments, scoped to the signed-in session. */
export const commentKeys = {
  all: (access: WorkspaceAccess) => ["comments", ...sessionScopeKey(access)] as const,
  thread: (access: WorkspaceAccess, kind: RecordKind, recordId: string) =>
    [...commentKeys.all(access), kind, recordId] as const,
  openThreads: (access: WorkspaceAccess, kind: RecordKind) =>
    [...commentKeys.all(access), "open-threads", kind] as const,
};

/** A record's threads, newest page first; later pages hold older threads. */
export function useCommentThread(access: WorkspaceAccess, kind: RecordKind, recordId: string) {
  return useInfiniteQuery({
    queryKey: commentKeys.thread(access, kind, recordId),
    queryFn: ({ pageParam, signal }) => loadComments(access, kind, recordId, pageParam, withRequestTimeout(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (page) => page.nextBefore,
    retry: false,
  });
}

/** How many threads that are not resolved each record of `kind` has, as the record itself counts them. */
export function useOpenThreadCounts(access: WorkspaceAccess, kind: RecordKind, enabled = true) {
  return useQuery({
    queryKey: commentKeys.openThreads(access, kind),
    queryFn: ({ signal }) => loadOpenThreadCounts(access, kind, withRequestTimeout(signal)),
    enabled,
  });
}

type ThreadData = InfiniteData<RecordComments, string | null>;

function mapThreads(data: ThreadData, change: (thread: CommentThread) => CommentThread): ThreadData {
  return { ...data, pages: data.pages.map((page) => ({ ...page, threads: page.threads.map(change) })) };
}

/** Writes a changed comment in place, whether it opened its thread or replies in it. */
function writeComment(data: ThreadData | undefined, comment: RecordComment): ThreadData | undefined {
  if (!data) return data;
  return mapThreads(data, (thread) => ({
    ...thread,
    comment: thread.comment.id === comment.id ? comment : thread.comment,
    replies: thread.replies.map((reply) => (reply.id === comment.id ? comment : reply)),
  }));
}

/** Writes a new comment into the record: a new thread at the start of the newest page, a reply at the end of its thread. */
function writeNewComment(data: ThreadData | undefined, comment: RecordComment): ThreadData | undefined {
  if (!data) return data;
  const known = data.pages.some((page) => page.threads.some((thread) => thread.comment.id === comment.id
    || thread.replies.some((reply) => reply.id === comment.id)));
  if (known) return writeComment(data, comment);
  const { replyToId } = comment;
  if (replyToId === null) {
    return {
      ...data,
      pages: data.pages.map((page, index) => (index === 0
        ? {
            ...page,
            total: page.total + 1,
            openThreads: page.openThreads + 1,
            threads: [{ comment, replies: [], resolution: null }, ...page.threads],
          }
        : page)),
    };
  }
  return {
    ...data,
    pages: data.pages.map((page, index) => ({
      ...page,
      total: index === 0 ? page.total + 1 : page.total,
      threads: page.threads.map((thread) => (thread.comment.id === replyToId
        ? { ...thread, replies: [...thread.replies, comment] }
        : thread)),
    })),
  };
}

/** Writes a thread as the server now has it, keeping the record's count of open threads in step. */
function writeThread(data: ThreadData | undefined, changed: CommentThread): ThreadData | undefined {
  if (!data) return data;
  const before = data.pages.flatMap((page) => page.threads).find((thread) => thread.comment.id === changed.comment.id);
  const delta = before === undefined || (before.resolution === null) === (changed.resolution === null)
    ? 0
    : changed.resolution === null ? 1 : -1;
  return {
    ...data,
    pages: data.pages.map((page, index) => ({
      ...page,
      openThreads: index === 0 ? Math.max(0, page.openThreads + delta) : page.openThreads,
      threads: page.threads.map((thread) => (thread.comment.id === changed.comment.id ? changed : thread)),
    })),
  };
}

/** The author's own open mentions on the record are done once they comment there. */
function closeOwnMentions(data: ThreadData | undefined): ThreadData | undefined {
  if (!data) return data;
  const close = (entry: RecordComment) => (entry.mentionOpen ? { ...entry, mentionOpen: false } : entry);
  return mapThreads(data, (thread) => ({ ...thread, comment: close(thread.comment), replies: thread.replies.map(close) }));
}

export function useAddComment(access: WorkspaceAccess, kind: RecordKind, recordId: string) {
  const queryClient = useQueryClient();
  const key = commentKeys.thread(access, kind, recordId);
  return useMutation({
    mutationFn: (input: {
      body: string;
      mentionMemberIds: readonly string[];
      requestId: string;
      replyToId: string | null;
      signal: AbortSignal;
    }) =>
      addComment(access, {
        kind,
        recordId,
        body: input.body,
        mentionMemberIds: input.mentionMemberIds,
        requestId: input.requestId,
        replyToId: input.replyToId,
      }, withRequestTimeout(input.signal)),
    onSuccess: (comment) => {
      queryClient.setQueryData<ThreadData>(key, (data) => writeNewComment(closeOwnMentions(data), comment));
      if (comment.replyToId === null) void queryClient.invalidateQueries({ queryKey: commentKeys.openThreads(access, kind) });
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
    },
  });
}

export function useMarkMentionDone(access: WorkspaceAccess, kind: RecordKind, recordId: string) {
  const queryClient = useQueryClient();
  const key = commentKeys.thread(access, kind, recordId);
  return useMutation({
    mutationFn: (input: { commentId: string; signal: AbortSignal }) =>
      markMentionDone(access, input.commentId, withRequestTimeout(input.signal)),
    onSuccess: (comment) => {
      queryClient.setQueryData<ThreadData>(key, (data) => writeComment(data, comment));
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
    },
  });
}

/** Resolves or reopens a thread; its mentions leave or come back to My work and the record's open count changes. */
export function useChangeThreadResolution(access: WorkspaceAccess, kind: RecordKind, recordId: string) {
  const queryClient = useQueryClient();
  const key = commentKeys.thread(access, kind, recordId);
  return useMutation({
    mutationFn: (input: { commentId: string; change: "resolve" | "reopen"; signal: AbortSignal }) =>
      changeThreadResolution(access, input.commentId, input.change, withRequestTimeout(input.signal)),
    onSuccess: (thread) => {
      queryClient.setQueryData<ThreadData>(key, (data) => writeThread(data, thread));
      void queryClient.invalidateQueries({ queryKey: commentKeys.openThreads(access, kind) });
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
    },
  });
}

/** Saves the new text of the signed-in member's own comment in place. */
export function useEditComment(access: WorkspaceAccess, kind: RecordKind, recordId: string) {
  const queryClient = useQueryClient();
  const key = commentKeys.thread(access, kind, recordId);
  return useMutation({
    mutationFn: (input: { commentId: string; body: string; signal: AbortSignal }) =>
      editComment(access, input.commentId, input.body, withRequestTimeout(input.signal)),
    onSuccess: (comment) => {
      queryClient.setQueryData<ThreadData>(key, (data) => writeComment(data, comment));
    },
  });
}

/**
 * Deletes the signed-in member's own comment. The server decides whether its thread still shows and what the record
 * counts, so the record's threads and open counts are read again, and My work, where its mentions asked.
 */
export function useDeleteComment(access: WorkspaceAccess, kind: RecordKind, recordId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: { commentId: string; signal: AbortSignal }) =>
      deleteComment(access, input.commentId, withRequestTimeout(input.signal)),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: commentKeys.thread(access, kind, recordId), exact: true });
      void queryClient.invalidateQueries({ queryKey: commentKeys.openThreads(access, kind), exact: true });
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
    },
  });
}

/**
 * Attaches files to a comment the signed-in member just added, one after another. The attached files are added to
 * the comment as the cache holds it when the upload ends, so an edit made meanwhile stays and a deleted comment stays
 * deleted; the names of the files that were not attached are returned, with the first refusal's error code.
 * No client timeout: the transfer time grows with the file and the uplink.
 */
export function useAttachCommentFiles(access: WorkspaceAccess, kind: RecordKind, recordId: string) {
  const queryClient = useQueryClient();
  const key = commentKeys.thread(access, kind, recordId);
  return useMutation({
    mutationFn: async (input: { comment: RecordComment; files: readonly File[]; signal: AbortSignal }) => {
      const attached: CommentFile[] = [];
      const failed: string[] = [];
      let failure: unknown = null;
      for (const file of input.files) {
        try {
          attached.push(await attachCommentFile(access, input.comment.id, file, createRequestId("file"), input.signal));
        } catch (error: unknown) {
          if (input.signal.aborted) throw error;
          failed.push(file.name);
          failure ??= error;
        }
      }
      return { commentId: input.comment.id, attached, failed, failure };
    },
    onSuccess: ({ commentId, attached }) => {
      if (attached.length === 0) return;
      const add = (comment: RecordComment) => (comment.id === commentId && !comment.deleted
        ? { ...comment, files: [...comment.files, ...attached.filter((file) => !comment.files.some((known) => known.id === file.id))] }
        : comment);
      const data = queryClient.getQueryData<ThreadData>(key);
      if (!data) {
        void queryClient.invalidateQueries({ queryKey: key, exact: true });
        return;
      }
      queryClient.setQueryData<ThreadData>(key, mapThreads(data, (thread) => ({
        ...thread,
        comment: add(thread.comment),
        replies: thread.replies.map(add),
      })));
    },
  });
}
