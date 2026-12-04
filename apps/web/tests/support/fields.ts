import type { Locator } from "@playwright/test";

// The error status a field shows under itself when a form check belongs to that field.
export function fieldError(scope: Locator, text: string | RegExp) {
  return scope.locator("[data-type='error']").filter({ hasText: text });
}
