import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { ActionLink, DividerRow, DividerRows, ItemLines, RowWithAction } from "../ui/layout";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { firstOpenStep, programProfileQuery } from "./transport";

const HEADING_ID = "setup-company-profile";

/**
 * The setup checklist's first row while the company profile is not finished: it opens the profile where it was left.
 * A failed read hides the row; the rest of the checklist does not depend on it.
 */
export function ProfilePromptRow({ access }: { access: WorkspaceAccess }) {
  const canOpen = !lacksViewCapability(access, "program-profile");
  const query = useQuery({ ...programProfileQuery(access), enabled: canOpen });
  if (!canOpen || !query.isSuccess || !firstOpenStep(query.data)) return null;
  const started = query.data !== null;
  return (
    <DividerRows as="ul" aria-label="Company profile">
      <DividerRow aria-labelledby={HEADING_ID}>
        <RowWithAction
          summary={(
            <ItemLines
              lead={<Text as="span" type="label" id={HEADING_ID}>Company profile</Text>}
              supporting={(
                <Text type="supporting" color="secondary">
                  A few questions about the company, so setup suggests the frameworks and connectors that fit.
                </Text>
              )}
            />
          )}
          action={<ActionLink href={workspaceHref("program-profile")} label={started ? "Continue profile" : "Start profile"} />}
        />
      </DividerRow>
    </DividerRows>
  );
}
