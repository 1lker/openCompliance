export const DRILL_PEEK_PREFIX = "drill:";

export function formatDrillPeekParam(drillId: string): string {
  return `${DRILL_PEEK_PREFIX}${drillId}`;
}

export function parseDrillPeekParam(value: string | null): string | null {
  if (!value || !value.startsWith(DRILL_PEEK_PREFIX)) return null;
  const id = value.slice(DRILL_PEEK_PREFIX.length).trim();
  return id.length > 0 ? id : null;
}
