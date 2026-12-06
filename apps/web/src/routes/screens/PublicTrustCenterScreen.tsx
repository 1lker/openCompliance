import { useParams } from "@tanstack/react-router";
import { PublicTrustCenterPage } from "../../trust-center/public/PublicTrustCenterPage";
import { usePublicTrustCenter } from "../../trust-center/public/queries";
import { useDocumentTitle } from "../../ui/documentTitle";
import { usePublicAppearanceMenu } from "../publicAppearance";

/** Anonymous public Trust Center route screen mounted at `/trust/$slug` outside WorkspaceShell. */
export default function PublicTrustCenterScreen() {
  const params = useParams({ strict: false });
  const slug = typeof params.slug === "string" ? params.slug : "";
  const state = usePublicTrustCenter(slug);
  const appearanceMenu = usePublicAppearanceMenu();
  useDocumentTitle(state.kind === "ready" ? state.data.title : "Trust Center");

  return <PublicTrustCenterPage state={state} appearanceMenu={appearanceMenu} />;
}
