import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { documentSearch } from "../evidence-documents/route";
import { personInSentence } from "../program-scope/ScopeRecords";
import { hrefForViewSearch } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { formatDateTime } from "../ui/format";
import { InlineFacts, ListRow, Rows, TightStack, type RowsKind } from "../ui/layout";
import type { PersonRecord } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { reachesSection } from "../workspace-session/capabilities";
import type { FixDocumentRef, TaskHistoryKind } from "./remediationTransport";

export type HistoryDisplayEntry = {
  kind: TaskHistoryKind;
  actor: PersonRecord | null;
  owner: PersonRecord | null;
  recordedAt: string;
  dueReason?: string | null;
  note?: string | null;
  fixDocument?: FixDocumentRef | null;
  handover?: { reason: string; from: PersonRecord };
};

function historyTitle(entry: HistoryDisplayEntry, firstAssigned: boolean, assignedLabel: string): string {
  switch (entry.kind) {
    case "assigned":
      return firstAssigned ? assignedLabel : "Owner changed";
    case "fixed":
      return "Fix recorded";
    case "returned":
      return "Fix sent back";
    case "verified":
      if (!entry.actor) return "Verified by passing run";
      return entry.note ? "Closed by decision" : "Fix verified";
    case "closed_without_proof":
      return "Closed without proof";
  }
}

/**
 * Chronological remediation task history (reversed from server `(recorded_at, id)` order, newest
 * first), keeping at most three layers per row: event title, one `InlineFacts` line (actor,
 * timestamp, linked fix document, assignee), and optional reason/note body.
 */
export function RemediationHistoryList({
  history,
  access,
  ariaLabel,
  ariaLabelledBy,
  kind = "records",
  showDueReason = false,
  assignedLabel = "Task assigned",
  openedAutomatically = false,
}: {
  history: readonly HistoryDisplayEntry[];
  access: WorkspaceAccess;
  ariaLabel?: string;
  ariaLabelledBy?: string;
  kind?: RowsKind;
  showDueReason?: boolean;
  assignedLabel?: string;
  /** The task was opened for the failing test's owner by the job that follows failing tests: its first assignment names no person as the one who opened it. */
  openedAutomatically?: boolean;
}) {
  const opensDocuments = access.role === "operator" && access.workspaceId !== "demo"
    && reachesSection(access, "evidenceDocuments");
  const firstAssignedOriginal = history.findIndex((entry) => entry.kind === "assigned");
  const newestFirst = [...history].reverse();
  const firstAssignedReversed = firstAssignedOriginal === -1 ? -1 : history.length - 1 - firstAssignedOriginal;

  return (
    <Rows
      aria-label={ariaLabel}
      aria-labelledby={ariaLabelledBy}
      kind={kind}
    >
      {newestFirst.map((entry, index) => {
        const body = entry.note ?? (showDueReason && entry.kind === "assigned" ? entry.dueReason : null);
        const automatic = openedAutomatically && index === firstAssignedReversed;
        const actorName = !(entry.kind === "verified" && !entry.actor) && !automatic
          ? (entry.actor ? personInSentence(entry.actor) : "Former member")
          : null;
        const metaTitle = [actorName, formatDateTime(entry.recordedAt)].filter(Boolean).join(", ");
        const hasBody = Boolean(entry.fixDocument || (entry.kind === "assigned" && entry.owner) || body || entry.handover);
        return (
          <ListRow
            key={`${entry.kind}-${entry.recordedAt}-${index}`}
            title={<Text weight="semibold">{automatic ? "Opened when the test failed" : historyTitle(entry, index === firstAssignedReversed, assignedLabel)}</Text>}
            meta={(
              <InlineFacts
                items={[
                  actorName ? <bdi key="actor">{actorName}</bdi> : null,
                  <DateText key="at" value={entry.recordedAt} withTime />,
                ]}
              />
            )}
            metaTitle={metaTitle}
            body={hasBody ? (
              <TightStack>
                {entry.kind === "assigned" && entry.owner && (
                  <Text type="supporting" color="secondary">
                    {entry.handover ? (
                      <>
                        Handed over from <bdi>{personInSentence(entry.handover.from)}</bdi> to{" "}
                        <bdi>{personInSentence(entry.owner)}</bdi>
                      </>
                    ) : automatic ? (
                      <>Assigned to the test's owner, <bdi>{personInSentence(entry.owner)}</bdi></>
                    ) : (
                      <>Assigned to <bdi>{personInSentence(entry.owner)}</bdi></>
                    )}
                  </Text>
                )}
                {entry.handover && <WrittenText>{entry.handover.reason}</WrittenText>}
                {entry.fixDocument && (
                  <Text type="supporting" color="secondary">
                    {opensDocuments ? (
                      <Link href={hrefForViewSearch(documentSearch(entry.fixDocument.id))} color="inherit">
                        {entry.fixDocument.title}
                      </Link>
                    ) : (
                      entry.fixDocument.title
                    )}
                    {` (v${entry.fixDocument.version})`}
                  </Text>
                )}
                {body && <WrittenText>{body}</WrittenText>}
              </TightStack>
            ) : undefined}
          />
        );
      })}
    </Rows>
  );
}
