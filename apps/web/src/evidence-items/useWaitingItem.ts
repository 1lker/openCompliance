import { useInfiniteQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { withRequestTimeout } from "../shared/timeouts";
import { evidenceItemKeys } from "./queryKeys";
import { listEvidenceItems, type EvidenceItem } from "./transport";

/** A required item with nothing behind it: the one that keeps the control from being evidenced, so it leads the list. */
export function needsRequiredEvidence(item: EvidenceItem): boolean {
  return item.status === "active" && item.need === "required" && item.state === "missing";
}

/** What the header's button adds evidence to: a required item with none, then one whose evidence is too old, then an offered item. */
function firstWaitingItem(items: readonly EvidenceItem[]): EvidenceItem | undefined {
  return items.find(needsRequiredEvidence)
    ?? items.find((item) => item.status === "active" && item.state === "stale")
    ?? items.find((item) => item.status === "active" && item.state === "missing");
}

/** The item of a control that waits for evidence first, from the same read as the control's evidence list. */
export function useWaitingItem(access: WorkspaceAccess, controlId: string, isEnabled: boolean): { isRead: boolean; item?: EvidenceItem } {
  const { data } = useInfiniteQuery({
    queryKey: evidenceItemKeys.control(access, controlId),
    queryFn: ({ pageParam, signal }) => listEvidenceItems(access, controlId, pageParam, withRequestTimeout(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
    enabled: isEnabled,
  });
  return { isRead: Boolean(data), item: data && firstWaitingItem(data.pages.flatMap((page) => page.items)) };
}
