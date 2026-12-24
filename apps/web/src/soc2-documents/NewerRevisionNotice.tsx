import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import type { SavedChange } from "../shared/savedChanges";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { Person } from "../ui/Person";
import type { Soc2Document } from "./transport";
import { approvedSince } from "./useDocumentWrite";

/** The document that a refused save found: as the form had it, as it is saved now, and what changed in the form. */
export type NewerRevision = { opened: Soc2Document; saved: Soc2Document; changes: SavedChange[] };

/** A colleague's approval is all that is new: the form says so in its error, since there is no newer value to show. */
export function isOnlyApproved(newer: NewerRevision | null): boolean {
  return newer !== null && newer.changes.length === 0;
}

/** Over a form whose save was refused: what a colleague changed in it, and that they approved the document meanwhile. */
export function NewerRevisionNotice({ newer }: { newer: NewerRevision | null }) {
  const { t } = useTranslation("soc2-documents");
  // A new list moves focus to the notice, so it stays the same one while the writer types.
  const changes = useMemo((): SavedChange[] => {
    if (!newer || isOnlyApproved(newer)) return [];
    const { opened, saved } = newer;
    const approver = approvedSince(opened, saved) ? saved.approval?.approvedBy : undefined;
    return [...newer.changes, ...(approver ? [{ label: t("record.approvedBy"), saved: <Person person={approver} inline /> }] : [])];
  }, [newer, t]);
  if (!newer || changes.length === 0) return null;
  const { opened, saved } = newer;
  // The record names only its last writer: with one revision in between, that is who made this change.
  const isLastChange = newer.changes.length > 0 && saved.currentRevision === opened.currentRevision + 1;
  return <SavedChangesNotice changes={changes} lastChange={isLastChange ? { by: saved.revisedBy, at: saved.revisedAt } : undefined} />;
}
