import type { WorkspaceAccess } from "../api";
import { TabCount } from "../ui/layout/TabCount";
import { useCommentThread } from "./queries";
import { CommentTotal } from "../ui/CommentTotal";
import { commentFact, type CommentCounts, type RecordKind } from "./transport";

/** Keep the full wording in stacked rows and on hover, without forcing a wide register to stack. */
export function commentColumn(counts?: CommentCounts, size: "text" | "short" = "text") {
  const label = commentFact(counts);
  return {
    key: "threads",
    size,
    content: counts && label ? <CommentTotal total={counts.total} label={label} /> : null,
  };
}

export function CommentCount({ access, kind, recordId, hideZero }: {
  hideZero?: boolean;
  access: WorkspaceAccess;
  kind: RecordKind;
  recordId: string;
}) {
  const thread = useCommentThread(access, kind, recordId);
  const total = thread.isSuccess ? thread.data.pages[0]?.total : undefined;
  return hideZero && total === 0 ? null : <TabCount value={total} />;
}
