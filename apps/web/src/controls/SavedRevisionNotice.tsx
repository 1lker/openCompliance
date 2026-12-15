import { Banner } from "@astryxdesign/core/Banner";
import { PageFailure } from "../ui/layout";
import type { Control } from "./transport";

/** While a replayed save reads the control's current revision, and when that read failed, with a way to read it again. */
export function SavedRevisionNotice({ receipt, failed, onRetry }: { receipt: Control; failed: boolean; onRetry: () => void }) {
  if (failed) {
    return (
      <PageFailure
        kind="refresh"
        announcement="alert"
        title={`Revision ${receipt.revision} was saved`}
        description="Could not load the current revision. Retry to continue."
        onRetry={onRetry}
      />
    );
  }
  return (
    <Banner
      status="info"
      role="status"
      title={`Revision ${receipt.revision} was saved`}
      description="Loading the current revision."
    />
  );
}
