import { Icon } from "@astryxdesign/core/Icon";
import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import type { Assignment } from "../policy-acknowledgements/transport";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { ActionLink, HomeCard, HomeNote, InlineRow, TightStack } from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import { myWorkKeys } from "./queries";
import { workRowHref } from "./transport";
import { Why, type QueueRow } from "./WorkTable";

/** Only the leading assignment needs a preview. The full revision and acknowledgement stay on Assigned policies. */
export function ParticipantPolicy({ access, item, assignment, asOf }: {
  access: WorkspaceAccess;
  item: QueueRow;
  assignment: Assignment;
  asOf: string;
}) {
  const preview = useQuery({
    queryKey: [...myWorkKeys.all(access), "policy-preview", assignment.id, assignment.revisionDigest],
    queryFn: async ({ signal }) => {
      const { readAssignedPolicy } = await import("../policy-acknowledgements/transport");
      const detail = await readAssignedPolicy(access, assignment, withRequestTimeout(signal));
      if (detail.assignment.acknowledgedAt || detail.policy.revisionDigest !== assignment.revisionDigest) return null;
      const line = detail.policy.content.trim().split(/\r?\n/, 1)[0] ?? "";
      const chars = Array.from(line);
      return chars.length > 180 ? chars.slice(0, 180).join("").trimEnd() + "…" : line;
    },
    retry: false,
    refetchOnWindowFocus: false,
    meta: { shellBackground: true },
  });
  return (
    <HomeCard
      title="Read and acknowledge"
      level={3}
      footer={<ActionLink label="Open policy" href={workRowHref(item, item.group, access)} />}
    >
      <InlineRow wrap="nowrap" vAlign="start">
        <Icon icon="oc:policies" color="secondary" />
        <TightStack>
          <WrittenText type="large" weight="semibold">{item.title}</WrittenText>
          <HomeNote>Revision {assignment.revision} · Assigned <DateText value={assignment.assignedAt} /></HomeNote>
          {item.dueOn && <Why item={item} asOf={asOf} />}
        </TightStack>
      </InlineRow>
      {preview.isSuccess && preview.data && <WrittenText>{preview.data}</WrittenText>}
    </HomeCard>
  );
}
