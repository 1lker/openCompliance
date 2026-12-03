import { Banner } from "@astryxdesign/core/Banner";
import type { ExampleRoleSwitch } from "./useExampleRoster";

/** Reports a failed role switch inside the signed-in workspace. */
export default function ExampleRoleNotice({ roles }: { roles: ExampleRoleSwitch }) {
  if (!roles.failed) return null;
  return <Banner status="error" role="alert" title="The role could not be switched. Try again." />;
}
