import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { Control } from "./transport";

/** While a replayed save reads the control's current revision, and when that read failed, with a way to read it again. */
export function SavedRevisionNotice({ receipt, failed, onRetry }: { receipt: Control; failed: boolean; onRetry: () => void }) {
  return (
    <Banner
      status={failed ? "warning" : "info"}
      role={failed ? "alert" : "status"}
      title={`Revision ${receipt.revision} was saved`}
      description={failed ? "Could not load the current revision. Retry to continue." : "Loading the current revision."}
      endContent={failed ? <Button label="Retry" variant="secondary" onClick={onRetry} /> : undefined}
    />
  );
}
