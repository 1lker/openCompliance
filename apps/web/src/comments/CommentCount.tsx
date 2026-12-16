import type { WorkspaceAccess } from "../api";
import { TabCount } from "../ui/layout/TabCount";
import { useCommentThread } from "./queries";
import type { RecordKind } from "./transport";

export function CommentCount({ access, kind, recordId }: {
  access: WorkspaceAccess;
  kind: RecordKind;
  recordId: string;
}) {
  const thread = useCommentThread(access, kind, recordId);
  return <TabCount value={thread.isSuccess ? thread.data.pages[0]?.total : undefined} />;
}
