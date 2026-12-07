import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { WorkspaceAccess } from "../api";
import { documentSearch } from "../evidence-documents/route";
import { personInSentence } from "../program-scope/ScopeRecords";
import { hrefForViewSearch } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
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
 * first), keeping at most three layers per row: event title, one `oc-facts-line` of facts (actor,
 * timestamp, linked fix document, assignee), and optional reason/note body.
 */
export function RemediationHistoryList({
  history,
  access,
  ariaLabel,
  ariaLabelledBy,
  density = "balanced",
  showDueReason = false,
  assignedLabel = "Task assigned",
}: {
  history: readonly HistoryDisplayEntry[];
  access: WorkspaceAccess;
  ariaLabel?: string;
  ariaLabelledBy?: string;
  density?: "compact" | "balanced";
  showDueReason?: boolean;
  assignedLabel?: string;
}) {
  const opensDocuments = access.role === "operator" && access.workspaceId !== "demo"
    && reachesSection(access, "evidenceDocuments");
  const firstAssignedOriginal = history.findIndex((entry) => entry.kind === "assigned");
  const newestFirst = [...history].reverse();
  const firstAssignedReversed = firstAssignedOriginal === -1 ? -1 : history.length - 1 - firstAssignedOriginal;

  return (
    <List
      aria-label={ariaLabel}
      aria-labelledby={ariaLabelledBy}
      density={density}
      hasDividers
      edge="flush"
    >
      {newestFirst.map((entry, index) => {
        const body = entry.note ?? (showDueReason && entry.kind === "assigned" ? entry.dueReason : null);
        return (
          <ListItem
            key={`${entry.kind}-${entry.recordedAt}-${index}`}
            label={historyTitle(entry, index === firstAssignedReversed, assignedLabel)}
            description={(
              <VStack gap={1}>
                <Text type="supporting" color="secondary" hasTabularNumbers className="oc-facts-line">
                  {!(entry.kind === "verified" && !entry.actor) && (
                    <Fact>
                      <bdi>{entry.actor ? personInSentence(entry.actor) : "Former member"}</bdi>
                    </Fact>
                  )}
                  <Fact><DateText value={entry.recordedAt} withTime /></Fact>
                  {entry.fixDocument && (
                    <Fact>
                      {opensDocuments ? (
                        <Link href={hrefForViewSearch(documentSearch(entry.fixDocument.id))} hasUnderline>
                          {entry.fixDocument.title}
                        </Link>
                      ) : (
                        entry.fixDocument.title
                      )}
                      {` (v${entry.fixDocument.version})`}
                    </Fact>
                  )}
                  {entry.kind === "assigned" && entry.owner && (
                    <Fact>Assigned to <bdi>{personInSentence(entry.owner)}</bdi></Fact>
                  )}
                </Text>
                {body && <WrittenText type="body">{body}</WrittenText>}
              </VStack>
            )}
          />
        );
      })}
    </List>
  );
}
