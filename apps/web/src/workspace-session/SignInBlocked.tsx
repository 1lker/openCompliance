import { Text } from "@astryxdesign/core/Text";

/** Why a sign-in form's button is off, in a sentence that says how to turn it on. The button points at it by `id`. */
export function SignInBlocked({ id, children }: { id: string; children: string }) {
  return <Text id={id} type="supporting" color="secondary" role="status">{children}</Text>;
}
