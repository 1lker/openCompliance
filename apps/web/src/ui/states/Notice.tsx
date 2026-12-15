import { Banner } from "@astryxdesign/core/Banner";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useState, type ReactNode } from "react";
import { useIsNarrow } from "../breakpoints";
import "./notice.css";

export type NoticeStatus = "info" | "warning" | "error";

export type NoticeProps = {
  /**
   * `"error"`: something failed and the reader can retry or fix it. `"warning"`: a lasting condition that blocks or
   * risks work (access denied, data may be stale). `"info"`: a lasting fact that changes what the reader can do.
   * A normal state ("Waiting for approval from Priya Shah") is a muted line or a fact, never a notice; a success is
   * a toast; a missing capability is `NotSetUp`.
   */
  status: NoticeStatus;
  /** One sentence: what is true. No "Please note", no "Warning:". */
  title: ReactNode;
  /** What to do about it, in one sentence. */
  description?: ReactNode;
  /** The one action, as a secondary `Button` whose label is not the page primary's. */
  action?: ReactNode;
  /** Content under the header, always visible (the field list of `FormErrorSummary`). */
  children?: ReactNode;
  /**
   * The live-region role. Defaults to `"alert"` for `status="error"` and `"status"` otherwise; `"none"` is for a
   * notice that is announced another way, such as one inside a region that takes focus.
   */
  announcement?: "alert" | "status" | "none";
};

/**
 * A lasting condition of this page or record, as one inline message in the content column (DESIGN.md 4.5). It is the
 * only way a screen shows a `Banner`: it never collapses, never dismisses, never spans past the column, and a screen
 * shows at most one, in the `Page` notice slot above the regions (or inside the form or picker it belongs to). Under 640
 * px its action moves under the text.
 */
export function Notice({ status, title, description, action, children, announcement }: NoticeProps) {
  const narrow = useIsNarrow();
  const role = announcement ?? (status === "error" ? "alert" : "status");
  // A polite live region that arrives together with its text is not read by every screen reader. The region mounts
  // with its text hidden from assistive technology and shows it a moment later, so the text is announced as it appears.
  const [isAnnounced, setIsAnnounced] = useState(role !== "status");
  useEffect(() => {
    if (!isAnnounced) setIsAnnounced(true);
  }, [isAnnounced]);
  const live = (node: ReactNode) => (isAnnounced || node === undefined || node === null ? node : <span aria-hidden="true">{node}</span>);
  // Below 640 the action sits under the text, so the sentence keeps the full column width.
  const stacksAction = narrow && action !== undefined && action !== null && action !== false;
  return (
    <Banner
      status={status}
      role={role === "none" ? undefined : role}
      container="card"
      collapsible={false}
      title={live(title)}
      description={stacksAction ? (
        <VStack gap={2} hAlign="start">
          <span>{live(description)}</span>
          {action}
        </VStack>
      ) : live(description)}
      endContent={stacksAction ? undefined : action}
      data-oc-notice={status}
    >
      {children}
    </Banner>
  );
}
