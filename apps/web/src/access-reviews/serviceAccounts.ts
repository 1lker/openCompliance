import { apiTokenScopes, type ApiTokenScope } from "../api-tokens/transport";
import { personFact } from "../ui/Person";
import type { AccessReviewServiceAccount } from "./transport";

/**
 * The member who answered for a service account when the review started, with `left the workspace` when they had
 * already left: the review shows that frozen fact, not whether they belong to the workspace today.
 */
export function serviceResponsible(service: AccessReviewServiceAccount): string {
  return personFact({ ...service.responsible, active: service.responsibleActive });
}

/** A frozen scope by its label in Settings; a scope this version does not know reads as it was recorded. */
export function serviceScopeLabel(scope: string): string {
  return Object.hasOwn(apiTokenScopes, scope) ? apiTokenScopes[scope as ApiTokenScope].label : scope;
}
