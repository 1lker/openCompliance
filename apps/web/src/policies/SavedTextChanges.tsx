import { changedLines } from "../shared/savedChanges";
import { WrittenText } from "../ui/WrittenText";
import { TextChanges } from "./PolicyComparison";
import type { PolicyComparison } from "./transport";

/** What someone else changed in the text; the whole text when only its formatting or the order of its lines differs. */
export function SavedTextChanges({ label, opened, saved }: { label: string; opened: string; saved: string }) {
  const { added, removed } = changedLines(opened, saved);
  if (!added && !removed) return <WrittenText as="p">{saved}</WrittenText>;
  const changes: PolicyComparison["changes"] = [];
  if (removed) changes.push({ kind: "removed", text: removed });
  if (added) changes.push({ kind: "added", text: added });
  return <TextChanges label={label} changes={changes} />;
}
