/** Light modules every reader needs around the code. */
const QUIET_ZONE = 4;

/**
 * A QR code drawn from rows of `1` (dark) and `0` (light). Always dark on white, in either theme: a phone's
 * camera reads no other contrast reliably. The label says what the code is for; the value itself is never text here.
 */
export function QrCode({ rows, label }: { rows: readonly string[]; label: string }) {
  const side = rows.length + QUIET_ZONE * 2;
  const modules = rows
    .map((row, y) => [...row].map((cell, x) => (cell === "1" ? `M${x + QUIET_ZONE} ${y + QUIET_ZONE}h1v1h-1z` : "")).join(""))
    .join("");
  return (
    <svg role="img" aria-label={label} viewBox={`0 0 ${side} ${side}`} width={184} height={184} shapeRendering="crispEdges">
      <rect width={side} height={side} fill="white" />
      <path d={modules} fill="black" />
    </svg>
  );
}
