import { Text } from "@astryxdesign/core/Text";
import { useId, type ReactNode, type Ref } from "react";
import { DateText } from "../DateText";
import { TabCount } from "../layout/TabCount";
import { DescriptionTip, isTipDescription, visibleDescription } from "../DescriptionTip";
import "../overlay/panel.css";

/**
 * One titled group of fields in a `FormDrawer`: a card on the drawer's tinted body with its heading first
 * ("Basics", "Ownership", "Review schedule"). A form that uses sections puts every field in one; a form without
 * sections is drawn as a single card by the drawer. Without a `title` it is a plain card (a stepped drawer's list).
 */
export function FormSection({ title, count, description, isDescriptionShown = false, actions, headingRef, children }: {
  title?: string;
  /** How many items the section lists, right after its title as a group header's count. Needs a `title`. */
  count?: number;
  /** The section's one action ("Add attendee"), at the end of the heading row. Needs a `title`. */
  actions?: ReactNode;
  /** For a stepped drawer that moves focus to the step's heading: the heading takes `tabIndex={-1}`. */
  headingRef?: Ref<HTMLHeadingElement>;
  /** Help for the section: plain text shows behind an (i) after the title; an element stays under the heading. */
  description?: ReactNode;
  /** The description is a state, a caution or an empty state the reader must see: it stays under the heading. */
  isDescriptionShown?: boolean;
  children?: ReactNode;
}) {
  const headingId = useId();
  const tip = !isDescriptionShown && isTipDescription(description);
  const shown = isDescriptionShown ? description : visibleDescription(description);
  return (
    <section className="oc-form-section" aria-labelledby={title ? headingId : undefined}>
      {title && (
        <div className="oc-form-section-heading">
          <div className="oc-form-section-heading-text">
            <span className="oc-form-section-title">
              <Text as="h3" aria-level={2} type="label" weight="semibold" display="block" id={headingId}
                ref={headingRef as Ref<HTMLElement>} tabIndex={headingRef ? -1 : undefined}>{title}</Text>
              <TabCount value={count} />
              {tip && <DescriptionTip title={title} description={description} />}
            </span>
            {shown && <Text type="supporting" color="secondary" display="block">{shown}</Text>}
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

/** Keep paired calendar controls aligned even outside a drawer's section container. */
export function DateFieldPair({ children }: { children: ReactNode }) {
  return <div className="oc-date-pair"><FieldPair>{children}</FieldPair></div>;
}

/** A recorded instant in place of an editable date, with an optional way back to calendar entry. */
export function FixedDateField({ label, value, action }: { label: string; value: string; action?: ReactNode }) {
  return (
    <div className="oc-fixed-date">
      <Text type="label">{label}</Text>
      <Text><DateText value={value} withTime /></Text>
      {action}
    </div>
  );
}
