import type { components } from "../../src/generated/schema";

type PersonRef = components["schemas"]["PersonRef"];

/** A workspace member as a response names them next to their member ID. */
export function person(id: string, displayName: string, active = true): PersonRef {
  return { id, displayName, active };
}
