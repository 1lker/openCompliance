import { dateLabel, formatInlineCount, translate } from "../i18n/securityOperations";
import { Trans, useTranslation } from "react-i18next";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { documentSearch } from "../evidence-documents/route";
import { personInSentence } from "../program-scope/ScopeRecords";
import { hrefForViewSearch } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { InlineFacts, ListRow, Rows, TightStack, type RowsKind } from "../ui/layout";
import type { PersonRecord } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { reachesSection } from "../workspace-session/capabilities";
import type { FixDocumentRef, TaskHistoryKind } from "./remediationTransport";
import { documentName } from "../shared/documentName";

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
      return firstAssigned ? assignedLabel : translate("remediation.ownerChanged");
    case "fixed":
      return translate("remediation.fixRecorded");
    case "returned":
      return translate("remediation.fixReturned");
    case "verified":
      if (!entry.actor) return translate("remediation.verifiedByRun");
      return entry.note ? translate("remediation.closedByDecision") : translate("remediation.fixVerified");
    case "closed_without_proof":
      return translate("remediation.closedWithoutProof");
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
  assignedLabel,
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
  const { t } = useTranslation("security-operations");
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
          ? (entry.actor ? personInSentence(entry.actor) : t("remediation.formerMember"))
          : null;
        const metaTitle = [actorName, dateLabel(entry.recordedAt, true)].filter(Boolean).join(", ");
        const hasBody = Boolean(entry.fixDocument || (entry.kind === "assigned" && entry.owner) || body || entry.handover);
        return (
          <ListRow
            key={`${entry.kind}-${entry.recordedAt}-${index}`}
            title={<Text weight="semibold">{automatic ? t("remediation.openedOnFailure") : historyTitle(entry, index === firstAssignedReversed, assignedLabel ?? t("remediation.taskAssigned"))}</Text>}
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
                    <Trans ns="security-operations"
                      i18nKey={entry.handover ? "remediation.handover" : automatic ? "remediation.assignedToOwner" : "remediation.assignedTo"}
                      components={{
                        previous: <bdi>{entry.handover && personInSentence(entry.handover.from)}</bdi>,
                        owner: <bdi>{personInSentence(entry.owner)}</bdi>,
                      }}
                    />
                  </Text>
                )}
                {entry.handover && <WrittenText>{entry.handover.reason}</WrittenText>}
                {entry.fixDocument && (
                  <Text type="supporting" color="secondary">
                    {opensDocuments ? (
                      <Link href={hrefForViewSearch(documentSearch(entry.fixDocument.id))} color="inherit">
                        {documentName(entry.fixDocument.title)}
                      </Link>
                    ) : (
                      documentName(entry.fixDocument.title)
                    )}
                    {t("remediation.shortVersion", { version: formatInlineCount(entry.fixDocument.version) })}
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
