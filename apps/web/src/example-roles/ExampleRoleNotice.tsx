import { useExampleRoster } from "./useExampleRoster";
import { Notice } from "../ui/states";

/** Reports a failed role switch inside the signed-in workspace. */
export default function ExampleRoleNotice() {
  const { failed } = useExampleRoster(false);
  if (!failed) return null;
  return <Notice status="error" title="The role could not be switched. Try again." />;
}
