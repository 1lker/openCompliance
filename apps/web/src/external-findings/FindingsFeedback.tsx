import { PageSkeleton, PeekSkeleton } from "../ui/states/PageSkeleton";

/** Loading skeleton matching the full-width External Findings register layout. */
export function FindingsSkeleton() {
  return <PageSkeleton kind="register" label="Loading external findings" rows={3} />;
}

/** Loading skeleton matching the full External Finding record page layout. */
export function FindingRecordSkeleton() {
  return <PageSkeleton kind="record" label="Loading finding details" />;
}

/** Loading skeleton matching the finding peek drawer body. */
export function FindingPeekSkeleton() {
  return <PeekSkeleton label="Loading finding details" />;
}
