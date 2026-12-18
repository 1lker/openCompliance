import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { checkDetailQuery, failingFinding } from "./checkFinding";

/** What a failed check found, in at most two secondary lines (the rest in its tooltip), read from the check; nothing while it loads or when it cannot tell. */
export function FailingFinding({ access, checkId }: { access: WorkspaceAccess; checkId: string }) {
  const check = useQuery(checkDetailQuery(access, checkId));
  const finding = check.data ? failingFinding(check.data) : undefined;
  return finding ? <Text color="secondary" maxLines={2}>{finding.text}</Text> : null;
}
