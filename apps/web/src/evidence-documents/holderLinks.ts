import type { WorkspaceAccess } from "../api";
import type { RetentionBlocker } from "../evidence-retention/types";
import { viewPaths, workspaceHref } from "../routes/paths";
import { lacksViewCapability } from "../workspace-session/capabilities";

/**
 * Resolves a retention active-holder blocker to the workspace record URL the signed-in member
 * can open directly, or `null` when the holder has no standalone route or the member lacks access.
 */
export function retentionHolderHref(
  blocker: Pick<RetentionBlocker, "kind" | "id">,
  access?: WorkspaceAccess,
): string | null {
  switch (blocker.kind) {
    case "control_pin":
      if (!blocker.id) return null;
      if (access && (access.role !== "operator" || lacksViewCapability(access, "controls"))) {
        return null;
      }
      return `${viewPaths.controls}/${encodeURIComponent(blocker.id)}`;
    case "open_engagement":
      if (!blocker.id) return null;
      if (
        access
        && ((access.role !== "operator" && access.role !== "reviewer")
          || lacksViewCapability(access, "engagements"))
      ) {
        return null;
      }
      return workspaceHref("engagements", { engagement: blocker.id });
    case "trust_center_publication":
      if (access && (access.role !== "operator" || lacksViewCapability(access, "trust-center"))) {
        return null;
      }
      return workspaceHref("trust-center");
    case "legal_hold":
      if (access && (access.role !== "operator" || lacksViewCapability(access, "evidence-retention"))) {
        return null;
      }
      return workspaceHref("evidence-retention", { tab: "holds" });
    case "open_remediation":
    case "active_member":
    default:
      return null;
  }
}
