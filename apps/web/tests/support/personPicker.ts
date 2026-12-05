import type { Locator, Page } from "@playwright/test";

const escaped = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/**
 * The person a member picker shows as chosen. The picker names the chosen person on a token, whose accessible
 * name is the field's label followed by the person, and keeps its search box empty. Clicking the token puts the
 * name back in the search box to choose someone else. `field` is the start of the field's label.
 */
export function chosenPerson(scope: Page | Locator, field: string): Locator {
  return scope.getByRole("button", { name: new RegExp(`^${escaped(field)}\\b`) });
}

/** A page of members that names everyone it lists, as the API does: a person it names no one for reads `Unknown member`. */
export function memberPage<Access>(access: Access, people: ReadonlyArray<readonly [memberId: string, displayName: string]>, nextAfter: string | null = null) {
  return {
    access,
    memberIds: people.map(([memberId]) => memberId),
    members: people.map(([memberId, displayName]) => ({ memberId, displayName })),
    nextAfter,
  };
}
