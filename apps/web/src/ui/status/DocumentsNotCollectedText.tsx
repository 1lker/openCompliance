import { StatusMark, type StatusTextSize } from "./StatusMark";

/** A control's required evidence documents that are missing or stale; nothing when every one is collected. */
export function DocumentsNotCollectedText({ count, size }: { count: number; size?: StatusTextSize }) {
  if (count <= 0) return null;
  return <StatusMark form="attention" label={`${count} required ${count === 1 ? "document" : "documents"} not collected`} size={size} />;
}
