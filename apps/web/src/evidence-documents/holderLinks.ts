import { recordLinkFor } from "../activity/recordLinks";
import type { WorkspaceAccess } from "../api";
import type { RetentionBlocker } from "../evidence-retention/types";
import { workspaceHref } from "../routes/paths";
import { soc2DocumentsHref } from "../soc2-documents/route";
import { lacksViewCapability } from "../workspace-session/capabilities";
import type { WorkspaceView } from "../workspace-session/types";

/** Whether the member opens every record of `view`, so a holder link never lands on a refusal. */
function opensEvery(view: WorkspaceView, access?: WorkspaceAccess): boolean {
  return !access || (access.role === "operator" && !lacksViewCapability(access, view));
}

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
      return blocker.id && opensEvery("controls", access) ? recordLinkFor("control", blocker.id)?.href ?? null : null;
    case "open_engagement":
    case "audit_figure":
      return blocker.id && opensEvery("engagements", access) ? recordLinkFor("engagement", blocker.id)?.href ?? null : null;
    case "trust_center_publication":
      return opensEvery("trust-center", access) ? recordLinkFor("trust_center", null)?.href ?? null : null;
    case "soc2_signed_copy":
      return blocker.id && opensEvery("engagements", access) ? soc2DocumentsHref({ documentId: blocker.id, tab: "signed" }) : null;
    case "legal_hold":
      // Legal holds have no record link of their own; they are listed on the retention page's Holds tab.
      return opensEvery("evidence-retention", access) ? workspaceHref("evidence-retention", { tab: "holds" }) : null;
    case "open_remediation":
      return blocker.id && opensEvery("my-work", access)
        ? workspaceHref("my-work", { scope: "everyone", kind: "remediation_task", peek: `remediation_task:${blocker.id}` })
        : null;
    case "active_member":
    default:
      return null;
  }
}
