export const systems = [
  ["google_workspace", "Google Workspace"],
  ["okta", "Okta"],
  ["entra", "Microsoft Entra ID"],
  ["github", "GitHub"],
  ["aws", "AWS IAM users (groups only)"],
] as const;

export function systemLabel(key: string) {
  return systems.find(([id]) => id === key)?.[1] ?? key;
}
