import { Button, type ButtonProps } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import "./back-link.css";

type BackLinkProps = Pick<ButtonProps,
  "label" | "href" | "onClick" | "isDisabled" | "isIconOnly" | "ref" | "aria-label" | "aria-describedby"
> & {
  /** Only a return that starts the line above a heading hangs its chevron into the gutter. */
  isFlush?: boolean;
  /** Keep the action hierarchy in a form footer or an empty state. */
  variant?: "ghost" | "secondary" | "primary";
};

/** A destination is a real link. A step, history entry or pane dismissal stays a button. */
export function BackLink({ label, isFlush, isIconOnly, variant = "ghost", ...props }: BackLinkProps) {
  return (
    <Button
      {...props}
      label={label}
      variant={variant}
      className="oc-back-link"
      data-flush={isFlush || undefined}
      icon={<Icon icon="chevronLeft" size="sm" color="inherit" />}
      isIconOnly={isIconOnly}
      tooltip={isIconOnly ? label : undefined}
    />
  );
}
