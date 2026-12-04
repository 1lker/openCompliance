import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { useState } from "react";
import AboutDialog from "./AboutDialog";

const label = "About";

const layouts = {
  rail: { className: "workspace-rail-utility-button", isIconOnly: false, width: "100%" },
  collapsed: { className: "workspace-rail-icon-button", isIconOnly: true, width: undefined },
  topbar: { className: undefined, isIconOnly: false, width: undefined },
} as const;

/** Opens About from the account area, shaped like the Appearance and Sign out controls beside it. */
export default function AboutButton({ layout }: { layout: keyof typeof layouts }) {
  const [isOpen, setIsOpen] = useState(false);
  const { className, isIconOnly, width } = layouts[layout];
  return (
    <>
      <Button
        label={label}
        variant="ghost"
        size="sm"
        className={className}
        width={width}
        isIconOnly={isIconOnly}
        icon={<Icon icon="info" size="sm" />}
        tooltip={isIconOnly ? label : undefined}
        onClick={() => setIsOpen(true)}
      />
      {isOpen && <AboutDialog onClose={() => setIsOpen(false)} />}
    </>
  );
}
