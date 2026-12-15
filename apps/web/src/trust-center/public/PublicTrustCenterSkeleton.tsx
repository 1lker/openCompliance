import { PendingBox, RecordSkeletonBody } from "../../ui/states/PageSkeleton";

/** Companion skeleton preserving the public Trust Center's header, facts strip, and document list layout. */
export function PublicTrustCenterSkeleton() {
  return (
    <PendingBox label="Loading Trust Center">
      <RecordSkeletonBody />
    </PendingBox>
  );
}
