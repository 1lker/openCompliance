import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Fragment } from "react";
import { useTranslation } from "react-i18next";
import { connectorCount } from "../connectors/connectorText";
import { personFact } from "../ui/Person";
import { InlineFacts, MachineText } from "../ui/layout";
import { DecisionGroup } from "../ui/layout/DecisionRows";
import { ProofRow } from "../ui/layout/ProofRows";
import { isFolder, resourceId } from "./exclusions";
import type { GoogleCloudExclusion } from "./transport";

/** How many rows show before the rest is one press away. */
const LEFT_OUT_PREVIEW = 5;

/** The projects and folders of the organization no run reads, each with who left it out and why. */
export default function LeftOutRegion({ leftOut, disconnected, busy, onLeaveOut, onReadAgain }: {
  leftOut: readonly GoogleCloudExclusion[];
  disconnected: boolean;
  busy: boolean;
  onLeaveOut: () => void;
  onReadAgain: (resource: string) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <DecisionGroup
      title={t("providers.googleCloud.leftOut.title")}
      count={leftOut.length || undefined}
      preview={LEFT_OUT_PREVIEW}
      empty={t("providers.googleCloud.leftOut.empty")}
      action={disconnected ? undefined : <Button label={t("providers.googleCloud.leftOut.action")} variant="secondary" onClick={onLeaveOut} />}
    >
      {leftOut.map(({ resource, name, reason, addedBy, addedAt, projects, found }) => {
        const folder = isFolder(resource);
        return (
          <ProofRow
            key={resource}
            tone="idle"
            title={name}
            detail={(
              <InlineFacts
                items={[
                  <Fragment key="id">
                    {folder ? t("providers.googleCloud.leftOut.folder") : t("providers.common.project")}
                    {" "}
                    <MachineText as="span" type="inherit" color="inherit">{resourceId(resource)}</MachineText>
                  </Fragment>,
                  !found && t("providers.googleCloud.leftOut.notFound"),
                  folder && found && t("providers.googleCloud.leftOut.unread", { count: projects.length, amount: connectorCount(projects.length) }),
                  <bdi key="reason">{reason}</bdi>,
                  personFact(addedBy),
                ]}
              />
            )}
            date={addedAt}
            menu={(
              <MoreMenu
                label={t("providers.common.actionsFor", { v0: name })}
                items={[{ label: t("providers.googleCloud.leftOut.readAgain"), isDisabled: busy, onClick: () => onReadAgain(resource) }]}
              />
            )}
          />
        );
      })}
    </DecisionGroup>
  );
}
