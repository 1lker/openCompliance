import { StatusMark, type BadgeTone } from "./StatusMark";

export type Level = "low" | "medium" | "high";

const LEVEL_TONES: Record<Level, BadgeTone> = { low: "neutral", medium: "warning", high: "error" };

/** A rated level (a risk's rating) as a chip: rising bars and its words, never the mark of a failed or a warning state. */
export function LevelMark({ level, label }: { level: Level; label: string }) {
  return <StatusMark form="badge" tone={LEVEL_TONES[level]} level={level} label={label} />;
}
