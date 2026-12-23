let running = 0;

/** Whether code no one has asked for yet is being fetched: its failure must not touch the page the person is on. */
export function isLoadingAhead(): boolean {
  return running > 0;
}

/** Runs `load` ahead of its use and forgets a failure: the same code is asked for again when it is needed. */
export async function loadAhead(load: () => Promise<unknown> | undefined): Promise<void> {
  running += 1;
  try {
    await load();
  } catch {
    // The navigation that needs this code loads it again and shows its own failure.
  } finally {
    running -= 1;
  }
}
