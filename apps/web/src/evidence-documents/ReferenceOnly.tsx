import { LifecycleText } from "../ui/status/LifecycleText";

/** Marks evidence or a report that records a reference and hash but holds no stored file. */
export function ReferenceOnly() {
  return <LifecycleText kind="stored_file" state="reference_only" />;
}
