/** Who may own a control: the picker filter that matches `CONTROL_OWNERS` on the server. */
export const CONTROL_OWNER = { capability: "contribution", reach: "own_controls" } as const;

/** Who may take a remediation, corrective action or evidence task: matches `ASSIGNED_WORK` on the server. */
export const TASK_OWNER = { capability: "contribution", reach: "assigned_work" } as const;
