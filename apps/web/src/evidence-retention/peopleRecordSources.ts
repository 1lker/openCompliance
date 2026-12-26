export type ExternalSourceSpec = {
  prefix: string;
  labelKey: string;
  firstLabelKey: string;
  firstPlaceholderKey: string;
  firstInputMode?: "numeric";
  secondLabelKey?: string;
  secondPlaceholderKey?: string;
  secondInputMode?: "numeric";
  splitOn?: "first" | "last";
};

/** The source of `person:<id>`: somebody in People who never had an account here. */
export const PERSON_RECORD_SOURCE = "person";

/** The source of `custom_list_record:<id>`: a record of one of the workspace's own lists. */
export const LIST_RECORD_SOURCE = "custom_list_record";

export const EXTERNAL_PEOPLE_RECORD_SOURCES: readonly ExternalSourceSpec[] = [
  {
    prefix: PERSON_RECORD_SOURCE,
    labelKey: "retention.source.person",
    firstLabelKey: "retention.source.personId",
    firstPlaceholderKey: "retention.source.idExample",
    firstInputMode: "numeric",
  },
  {
    prefix: LIST_RECORD_SOURCE,
    labelKey: "retention.source.listRecord",
    firstLabelKey: "retention.source.listRecordId",
    firstPlaceholderKey: "retention.source.idExample",
    firstInputMode: "numeric",
  },
  {
    prefix: "google_admin",
    labelKey: "retention.source.googleAdmin",
    firstLabelKey: "retention.source.userId",
    firstPlaceholderKey: "retention.source.userExample",
  },
  {
    prefix: "okta_admin",
    labelKey: "retention.source.oktaAdmin",
    firstLabelKey: "retention.source.userId",
    firstPlaceholderKey: "retention.source.userExample",
  },
  {
    prefix: "entra_admin",
    labelKey: "retention.source.entraAdmin",
    firstLabelKey: "retention.source.objectId",
    firstPlaceholderKey: "retention.source.uuidExample",
  },
  {
    prefix: "hr_roster",
    labelKey: "retention.source.hrRoster",
    firstLabelKey: "retention.source.provider",
    firstPlaceholderKey: "retention.source.hrExample",
  },
  {
    prefix: "vendor_contact",
    labelKey: "retention.source.vendorContact",
    firstLabelKey: "retention.source.contactId",
    firstPlaceholderKey: "retention.source.idExample",
    firstInputMode: "numeric",
  },
  {
    prefix: "training_snapshot",
    labelKey: "retention.source.training",
    firstLabelKey: "retention.source.provider",
    firstPlaceholderKey: "retention.source.trainingExample",
  },
  {
    prefix: "people_joins_screening_import",
    labelKey: "retention.source.screeningImport",
    firstLabelKey: "retention.source.importId",
    firstPlaceholderKey: "retention.source.importExample",
    firstInputMode: "numeric",
  },
  {
    prefix: "people_joins_training_import",
    labelKey: "retention.source.trainingImport",
    firstLabelKey: "retention.source.importId",
    firstPlaceholderKey: "retention.source.importExample",
    firstInputMode: "numeric",
  },
  {
    prefix: "account_asset",
    labelKey: "retention.source.assetAccount",
    firstLabelKey: "retention.source.assetId",
    firstPlaceholderKey: "retention.source.importExample",
    firstInputMode: "numeric",
  },
  {
    prefix: "azure_devops_identity",
    labelKey: "retention.source.azureUser",
    firstLabelKey: "retention.source.userKey",
    firstPlaceholderKey: "retention.source.keyExample",
  },
  {
    prefix: "azure_devops_pr_author",
    labelKey: "retention.source.azureAuthor",
    firstLabelKey: "retention.source.repository",
    firstPlaceholderKey: "retention.source.repoExample",
    secondLabelKey: "retention.source.pullRequest",
    secondPlaceholderKey: "retention.source.idExample",
    secondInputMode: "numeric",
    splitOn: "last",
  },
  {
    prefix: "bitbucket_identity",
    labelKey: "retention.source.bitbucket",
    firstLabelKey: "retention.source.account",
    firstPlaceholderKey: "retention.source.uuidExample",
  },
  {
    prefix: "gitlab_identity",
    labelKey: "retention.source.gitlab",
    firstLabelKey: "retention.source.projectId",
    firstPlaceholderKey: "retention.source.idExample",
    firstInputMode: "numeric",
    secondLabelKey: "retention.source.user",
    secondPlaceholderKey: "retention.source.usernameExample",
    splitOn: "first",
  },
  {
    prefix: "gitlab_mr_author",
    labelKey: "retention.source.gitlabAuthor",
    firstLabelKey: "retention.source.projectId",
    firstPlaceholderKey: "retention.source.idExample",
    firstInputMode: "numeric",
    secondLabelKey: "retention.source.mergeRequest",
    secondPlaceholderKey: "retention.source.requestExample",
    secondInputMode: "numeric",
    splitOn: "first",
  },
  {
    prefix: "gitlab_retrospective_approval",
    labelKey: "retention.source.gitlabApproval",
    firstLabelKey: "retention.source.projectId",
    firstPlaceholderKey: "retention.source.idExample",
    firstInputMode: "numeric",
    secondLabelKey: "retention.source.mergeRequest",
    secondPlaceholderKey: "retention.source.requestExample",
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
  labelKey: "retention.people.member",
  firstLabelKey: "retention.source.memberId",
  firstPlaceholderKey: "retention.source.memberExample",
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
      if (spec.secondLabelKey) {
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
  if (!spec.secondLabelKey) {
    return left ? `${spec.prefix}:${left}` : "";
  }
  const right = second.trim();
  return left && right ? `${spec.prefix}:${left}:${right}` : "";
}
