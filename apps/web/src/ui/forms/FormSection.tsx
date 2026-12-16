import { Text } from "@astryxdesign/core/Text";
import { useId, type ReactNode, type Ref } from "react";
import "../overlay/panel.css";

/**
 * One titled group of fields in a `FormDrawer`: a card on the drawer's tinted body with its heading first
 * ("Basics", "Ownership", "Review schedule"). A form that uses sections puts every field in one; a form without
 * sections is drawn as a single card by the drawer. Without a `title` it is a plain card (a stepped drawer's list).
 */
export function FormSection({ title, description, actions, headingRef, children }: {
  title?: string;
  /** The section's one action ("Add attendee"), at the end of the heading row. Needs a `title`. */
  actions?: ReactNode;
  /** For a stepped drawer that moves focus to the step's heading: the heading takes `tabIndex={-1}`. */
  headingRef?: Ref<HTMLHeadingElement>;
  /** One short line of help under the heading, in secondary ink. */
  description?: ReactNode;
  children?: ReactNode;
}) {
  const headingId = useId();
  return (
    <section className="oc-form-section" aria-labelledby={title ? headingId : undefined}>
      {title && (
        <div className="oc-form-section-heading">
          <div className="oc-form-section-heading-text">
            <Text as="h3" aria-level={2} type="label" weight="semibold" display="block" id={headingId}
              ref={headingRef as Ref<HTMLElement>} tabIndex={headingRef ? -1 : undefined}>{title}</Text>
            {description && <Text type="supporting" color="secondary" display="block">{description}</Text>}
          </div>
          {actions && <div className="oc-form-section-actions">{actions}</div>}
        </div>
      )}
      <div className="oc-form-section-fields">{children}</div>
    </section>
  );
}

/**
 * Short fields side by side inside a `FormSection` (date + interval, likelihood + impact, owner + reporter): two even
 * columns while the card has room for them, one column in a narrow panel. The fields' boxes share one line.
 */
export function FieldPair({ children }: { children?: ReactNode }) {
  return <div className="oc-field-pair">{children}</div>;
}
