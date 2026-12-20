import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Text } from "@astryxdesign/core/Text";
import { useId, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { DescriptionTip } from "../DescriptionTip";
import { BreakAtSeparators } from "../BreakAtSeparators";
import { MachineText, TightStack } from "./TextHelpers";
import { Region } from "../Region";

/** Keep the permission and its grant state readable independently of the explanation. */
export function PermissionLabel({ name, purpose, children }: {
  name: string;
  purpose: string;
  children?: ReactNode;
}) {
  return (
    <span className="oc-connector-help-label">
      <span>{children ?? <MachineText as="span"><BreakAtSeparators value={name} /></MachineText>}</span>
      {purpose && <DescriptionTip title={name} description={purpose} opensBelow />}
    </span>
  );
}

/** Multi-paragraph setup help expands in place so it can be read at any zoom. */
export function ConnectorHelpRegion({ title, meta, description, notes, children }: {
  title: string;
  meta?: ReactNode;
  description?: string;
  notes: ReactNode;
  children: ReactNode;
}) {
  const { t } = useTranslation("shell-home");
  const [open, setOpen] = useState(false);
  const id = useId();
  return (
    <Region
      title={title}
      meta={meta}
      actions={(
        <IconButton
          className="oc-help-trigger"
          variant="ghost"
          size="sm"
          icon={<Icon icon="info" size="sm" />}
          label={t("descriptionTip.about", { title })}
          aria-expanded={open}
          aria-controls={open ? id : undefined}
          onClick={() => setOpen(!open)}
          onKeyDown={(event) => {
            if (open && event.key === "Escape") {
              event.preventDefault();
              setOpen(false);
            }
          }}
        />
      )}
    >
      {open && (
        <div id={id} className="oc-region-body-description">
          <TightStack>
            {description && <Text color="secondary">{description}</Text>}
            {notes}
          </TightStack>
        </div>
      )}
      {children}
    </Region>
  );
}
