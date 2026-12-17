import { translate } from "../i18n/accessReviews";

export const systems = ["google_workspace", "okta", "entra", "github", "aws"] as const;

export function systemLabel(key: string) {
  switch (key) {
    case "google_workspace": return translate("googleWorkspace");
    case "okta": return translate("okta");
    case "entra": return translate("entra");
    case "github": return translate("github");
    case "aws": return translate("iam");
    default: return key;
  }
}
