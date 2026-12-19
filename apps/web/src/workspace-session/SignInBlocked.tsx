import { Text } from "@astryxdesign/core/Text";

/**
 * One line above a sign-in form's submit while it cannot be pressed, saying what it needs. It sits with the submit,
 * as a form drawer's footer sets its reason, not between the submit and the field. The button points at it by `id`.
 */
export function SignInBlocked({ id, children }: { id: string; children: string }) {
  return <Text id={id} type="supporting" color="secondary" role="status">{children}</Text>;
}
