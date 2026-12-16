import { translate } from "../i18n/accessReviews";

export const systems = ["google_workspace", "okta", "entra", "github", "aws"] as const;

export function systemLabel(key: string) {
  switch (key) {
    case "google_workspace": return "Google Workspace";
    case "okta": return "Okta";
    case "entra": return "Microsoft Entra ID";
    case "github": return "GitHub";
    case "aws": return translate("iam");
    default: return key;
  }
}
