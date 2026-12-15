export type ExternalSourceSpec = {
  prefix: string;
  label: string;
  firstLabel: string;
  firstPlaceholder: string;
  firstInputMode?: "numeric";
  secondLabel?: string;
  secondPlaceholder?: string;
  secondInputMode?: "numeric";
  splitOn?: "first" | "last";
};

export const EXTERNAL_PEOPLE_RECORD_SOURCES: readonly ExternalSourceSpec[] = [
  {
    prefix: "google_admin",
    label: "Google Workspace admin",
    firstLabel: "User ID",
    firstPlaceholder: "user-1",
  },
  {
    prefix: "hr_roster",
    label: "HR roster",
    firstLabel: "Provider",
    firstPlaceholder: "bamboohr",
  },
  {
    prefix: "vendor_contact",
    label: "Vendor contact",
    firstLabel: "Contact ID",
    firstPlaceholder: "42",
    firstInputMode: "numeric",
  },
  {
    prefix: "training_snapshot",
    label: "Training snapshot",
    firstLabel: "Provider",
    firstPlaceholder: "knowbe4",
  },
  {
    prefix: "people_joins_screening_import",
    label: "Pre-employment screening import",
    firstLabel: "Import ID",
    firstPlaceholder: "12",
    firstInputMode: "numeric",
  },
  {
    prefix: "people_joins_training_import",
    label: "Training completion import",
    firstLabel: "Import ID",
    firstPlaceholder: "12",
    firstInputMode: "numeric",
  },
  {
    prefix: "account_asset",
    label: "Asset inventory account",
    firstLabel: "Asset ID",
    firstPlaceholder: "12",
    firstInputMode: "numeric",
  },
  {
    prefix: "azure_devops_identity",
    label: "Azure DevOps user",
    firstLabel: "User key",
    firstPlaceholder: "user-key",
  },
  {
    prefix: "azure_devops_pr_author",
    label: "Azure DevOps pull request author",
    firstLabel: "Repository",
    firstPlaceholder: "org/repo",
    secondLabel: "Pull request number",
    secondPlaceholder: "42",
    secondInputMode: "numeric",
    splitOn: "last",
  },
  {
    prefix: "bitbucket_identity",
    label: "Bitbucket Cloud user",
    firstLabel: "Account UUID",
    firstPlaceholder: "account-uuid",
  },
  {
    prefix: "gitlab_identity",
    label: "GitLab user",
    firstLabel: "Project ID",
    firstPlaceholder: "42",
    firstInputMode: "numeric",
    secondLabel: "User",
    secondPlaceholder: "username",
    splitOn: "first",
  },
  {
    prefix: "gitlab_mr_author",
    label: "GitLab merge request author",
    firstLabel: "Project ID",
    firstPlaceholder: "42",
    firstInputMode: "numeric",
    secondLabel: "Merge request number",
    secondPlaceholder: "18",
    secondInputMode: "numeric",
    splitOn: "first",
  },
  {
    prefix: "gitlab_retrospective_approval",
    label: "GitLab retrospective approval",
    firstLabel: "Project ID",
    firstPlaceholder: "42",
    firstInputMode: "numeric",
    secondLabel: "Merge request number",
    secondPlaceholder: "18",
    secondInputMode: "numeric",
    splitOn: "first",
  },
];

/** The start of a people record ID that names a workspace member: `member:<memberId>`. */
export const MEMBER_RECORD_PREFIX = "member:";

/** The member a retention record is, or null when it is not a workspace member's people record. */
export function memberOfPeopleRecord(item: { evidenceClass: string; recordId: string }): string | null {
  if (item.evidenceClass !== "people_records" || !item.recordId.startsWith(MEMBER_RECORD_PREFIX)) return null;
  return item.recordId.slice(MEMBER_RECORD_PREFIX.length) || null;
}

export const MEMBER_PEOPLE_RECORD_SOURCE: ExternalSourceSpec = {
  prefix: "member",
  label: "Workspace member",
  firstLabel: "Member ID",
  firstPlaceholder: "member-id",
};

export function parseExternalPeopleRecord(
  raw: string,
  specs: readonly ExternalSourceSpec[],
): { prefix: string; first: string; second: string } {
  const trimmed = raw.trim();
  const firstColon = trimmed.indexOf(":");
  if (firstColon > 0) {
    const prefix = trimmed.slice(0, firstColon);
    const rest = trimmed.slice(firstColon + 1);
    const spec = specs.find((item) => item.prefix === prefix);
    if (spec) {
      if (spec.secondLabel) {
        const splitAt = spec.splitOn === "last" ? rest.lastIndexOf(":") : rest.indexOf(":");
        if (splitAt >= 0) {
          return { prefix, first: rest.slice(0, splitAt), second: rest.slice(splitAt + 1) };
        }
        return { prefix, first: rest, second: "" };
      }
      return { prefix, first: rest, second: "" };
    }
  }
  return { prefix: specs[0]!.prefix, first: "", second: "" };
}

export function composeExternalPeopleRecord(spec: ExternalSourceSpec, first: string, second: string): string {
  const left = first.trim();
  if (!spec.secondLabel) {
    return left ? `${spec.prefix}:${left}` : "";
  }
  const right = second.trim();
  return left && right ? `${spec.prefix}:${left}:${right}` : "";
}
