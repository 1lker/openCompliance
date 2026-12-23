import type { ListAssignmentMembersQuery } from "../assignment-members/transport";

/** Who may own a control: the picker filter that matches `CONTROL_OWNERS` on the server. */
export const CONTROL_OWNER = { capability: "contribution", reach: "own_controls" } as const;

/**
 * Who may take a remediation, corrective action or evidence task: a member who may contribute to the work assigned
 * to them. Matches `ASSIGNED_WORK` on the server, which refuses anyone else, so the pickers offer only them.
 */
export const TASK_OWNER = { capability: "contribution", reach: "assigned_work" } as const;

/**
 * Who may own a vendor, a vulnerability or an incident: a member who can open it. The server names them, by the rule
 * it applies to the save (`VENDOR_OWNERS`, `VULNERABILITY_OWNERS`, `INCIDENT_OWNERS`).
 */
export const VENDOR_OWNER = { ownerOf: "vendor" } as const;
export const VULNERABILITY_OWNER = { ownerOf: "vulnerability" } as const;
export const INCIDENT_OWNER = { ownerOf: "incident" } as const;

/** A picker filter that offers only the members who may own the record. */
export type OwnerEligibility = Pick<ListAssignmentMembersQuery, "capability" | "reach" | "ownerOf">;
