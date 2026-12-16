import { Identifier } from "../ui/Identifier";
import { WrittenText } from "../ui/WrittenText";
import { observationDetail } from "./observationDetail";

/** A Git commit as an observation's sentence names it: the full 40-character SHA-1. */
const COMMIT = /\b([0-9a-f]{40})\b/;

/**
 * An observation's sentence in the open check. A commit the sentence names is drawn as an
 * `Identifier`, shortened with a control that copies the whole value; the stored sentence is unchanged.
 */
export function ObservationDetailText({ detail }: { detail: string }) {
  const parts = observationDetail(detail).split(COMMIT);
  return (
    <WrittenText>
      {parts.map((part, index) => (
        index % 2 === 1 ? <Identifier key={`${index}:${part}`} value={part} label="commit" /> : part
      ))}
    </WrittenText>
  );
}
