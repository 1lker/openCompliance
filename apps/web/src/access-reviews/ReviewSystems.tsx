import { useTranslation } from "react-i18next";
import { TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { systemLabel } from "./systems";
import type { AccessReview } from "./transport";

/** The connected systems a review reads; its source note lists their keys. */
export function reviewProviders(review: AccessReview): string[] {
  return review.source === "connected" ? (review.sourceNote ?? "").split(",").map((key) => key.trim()).filter(Boolean) : [];
}

/** Whether a system may be read completely and still list nobody: service accounts alone can hold every role in it. */
export function canListNobody(provider: string): boolean {
  return provider === "google_cloud" || provider === "azure";
}

/** Where a review's accounts come from, under a column that says so: each system with its logo, on its own line. */
export function ReviewSystems({ source, providers, note }: {
  source: AccessReview["source"];
  providers: readonly string[];
  /** The words an imported list came with. */
  note?: string | null;
}) {
  const { t } = useTranslation("access-reviews");
  if (source === "workspace_members") return <>{t("workspaceMembers")}</>;
  if (providers.length === 0) return note ? <bdi>{note}</bdi> : null;
  return (
    <TightStack>
      {providers.map((id) => <Mark key={id} kind="connector" id={id} inline>{systemLabel(id)}</Mark>)}
    </TightStack>
  );
}
