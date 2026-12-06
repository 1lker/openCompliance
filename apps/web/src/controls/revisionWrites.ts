import type { Control } from "./transport";

/**
 * A write to a control answered 404: either the control left the reader's scope, or a member the definition names
 * (its owner or evidence assignee) cannot take it. Reading the control tells which. While the control still reads,
 * `onRead` keeps what the read returned and this resolves true, so the write's own 404 stands and the form names the
 * member; otherwise `onLost` takes the read's failure and this resolves false.
 */
export async function confirmWriteScope<T>(
  read: (signal: AbortSignal) => Promise<T>,
  signal: AbortSignal,
  { onRead, onLost }: { onRead?: (value: T) => void; onLost: (failure: unknown) => void },
): Promise<boolean> {
  try {
    const value = await read(signal);
    if (!signal.aborted) onRead?.(value);
    return !signal.aborted;
  } catch (failure) {
    if (!signal.aborted) onLost(failure);
    return false;
  }
}

/**
 * A save answered 200 replayed an earlier request: its receipt is the revision that request saved, which a later
 * save may have replaced. Reads the control's current revision, which is never older than the receipt.
 */
export async function readAfterReplay(
  read: (signal: AbortSignal) => Promise<Control>,
  receipt: Control,
  signal: AbortSignal,
): Promise<Control> {
  const latest = await read(signal);
  if (latest.revision < receipt.revision) throw new Error("Latest revision is older than the saved receipt");
  return latest;
}
