import { Banner } from "@astryxdesign/core/Banner";
import { useExampleRoster } from "./useExampleRoster";

/** Reports a failed role switch inside the signed-in workspace. */
export default function ExampleRoleNotice() {
  const { failed } = useExampleRoster(false);
  if (!failed) return null;
  return <Banner status="error" role="alert" title="The role could not be switched. Try again." />;
}
