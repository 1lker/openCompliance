import { useInfiniteQuery, useMutation, useQueryClient, type InfiniteData } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { myWorkKeys } from "../my-work/queries";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import {
  addComment,
  loadComments,
  markMentionDone,
  type CommentThread,
  type RecordComment,
  type RecordKind,
} from "./transport";

/** Query keys of record comments, scoped to the signed-in session. */
export const commentKeys = {
  all: (access: WorkspaceAccess) => ["comments", ...sessionScopeKey(access)] as const,
  thread: (access: WorkspaceAccess, kind: RecordKind, recordId: string) =>
    [...commentKeys.all(access), kind, recordId] as const,
};

/** A record's comments, newest page first; later pages hold older comments. */
export function useCommentThread(access: WorkspaceAccess, kind: RecordKind, recordId: string) {
  return useInfiniteQuery({
    queryKey: commentKeys.thread(access, kind, recordId),
    queryFn: ({ pageParam, signal }) => loadComments(access, kind, recordId, pageParam, withRequestTimeout(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (page) => page.nextBefore,
    retry: false,
  });
}

type ThreadData = InfiniteData<CommentThread, string | null>;

/** Writes a returned comment into the thread: a new one at the start of the newest page, a changed one in place. */
function writeComment(data: ThreadData | undefined, comment: RecordComment, isNew: boolean): ThreadData | undefined {
  if (!data) return data;
  const known = data.pages.some((page) => page.comments.some((entry) => entry.id === comment.id));
  return {
    ...data,
    pages: data.pages.map((page, index) => {
      if (known) {
        return { ...page, comments: page.comments.map((entry) => (entry.id === comment.id ? comment : entry)) };
      }
      return index === 0 && isNew
        ? { ...page, total: page.total + 1, comments: [comment, ...page.comments] }
        : page;
    }),
  };
}

/** The author's own open mentions on the record are done once they comment there. */
function closeOwnMentions(data: ThreadData | undefined): ThreadData | undefined {
  if (!data) return data;
  return {
    ...data,
    pages: data.pages.map((page) => ({
      ...page,
      comments: page.comments.map((entry) => (entry.mentionOpen ? { ...entry, mentionOpen: false } : entry)),
    })),
  };
}

export function useAddComment(access: WorkspaceAccess, kind: RecordKind, recordId: string) {
  const queryClient = useQueryClient();
  const key = commentKeys.thread(access, kind, recordId);
  return useMutation({
    mutationFn: (input: { body: string; mentionMemberIds: readonly string[]; requestId: string; signal: AbortSignal }) =>
      addComment(access, { kind, recordId, body: input.body, mentionMemberIds: input.mentionMemberIds, requestId: input.requestId },
        withRequestTimeout(input.signal)),
    onSuccess: (comment) => {
      queryClient.setQueryData<ThreadData>(key, (data) => writeComment(closeOwnMentions(data), comment, true));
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
      queryClient.setQueryData<ThreadData>(key, (data) => writeComment(data, comment, false));
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
    },
  });
}
