/** Who may be asked for evidence; the server refuses every other role. */
export const ASSIGNABLE_ROLES = ["operator", "participant"] as const;

export type AssignableRole = (typeof ASSIGNABLE_ROLES)[number];
