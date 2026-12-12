import type { ListAssignmentMembersQuery } from "../assignment-members/transport";

/** Who may be asked for evidence; matches server `roles::ASSIGNEES` (`contribution:assigned_work` operators and participants). */
export const ASSIGNABLE_ROLES = ["operator", "participant"] as const;
export const ASSIGNABLE_OPERATOR_CAPABILITY: NonNullable<ListAssignmentMembersQuery["capability"]> = "contribution";
export const ASSIGNABLE_OPERATOR_REACH: NonNullable<ListAssignmentMembersQuery["reach"]> = "assigned_work";

export type AssignableRole = (typeof ASSIGNABLE_ROLES)[number];
