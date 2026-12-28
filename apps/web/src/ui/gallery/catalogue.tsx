import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";

/** One entry of the catalogue's side navigation: the id of a `Group` and its title. */
export type CatalogueEntry = { id: string; title: string };

/** A heading in the side navigation and the groups under it, in page order. */
export type CatalogueCategory = { id: string; title: string; entries: readonly CatalogueEntry[] };

/**
 * The catalogue's table of contents. Every `Group` on the page is listed here once, under the category it belongs
 * to, in the order the page draws it; `tests` never read this list, it only drives the side navigation.
 */
export const CATALOGUE: readonly CatalogueCategory[] = [
  {
    id: "foundations",
    title: "Foundations",
    entries: [
      { id: "gallery-icons", title: "Icons" },
      { id: "gallery-marks", title: "Marks" },
    ],
  },
  {
    id: "display",
    title: "People, values and dates",
    entries: [
      { id: "gallery-people", title: "People" },
      { id: "gallery-identifiers", title: "Identifiers" },
      { id: "gallery-dates", title: "Dates" },
      { id: "gallery-inline-facts", title: "Inline facts" },
    ],
  },
  {
    id: "status",
    title: "Status",
    entries: [
      { id: "gallery-results", title: "Check results" },
      { id: "gallery-health", title: "Connection health" },
      { id: "gallery-coverage", title: "Source coverage" },
      { id: "gallery-disposition", title: "Reviewer disposition" },
      { id: "gallery-readiness", title: "Readiness" },
      { id: "gallery-evidence-status", title: "Evidence" },
      { id: "gallery-decisions-status", title: "Exceptions and remediation" },
      { id: "gallery-audit-status", title: "Audit requests" },
      { id: "gallery-scanner-status", title: "Scanner reports" },
      { id: "gallery-setup-stage", title: "Setup stage" },
      { id: "gallery-lifecycle", title: "Lifecycle" },
      { id: "gallery-time", title: "Governing dates" },
      { id: "gallery-unknown", title: "Unknown values" },
    ],
  },
  {
    id: "layout",
    title: "Page layout",
    entries: [
      { id: "gallery-page-header", title: "Page header" },
      { id: "gallery-tabs", title: "Tabs" },
      { id: "gallery-toolbar", title: "Toolbar" },
      { id: "gallery-tiles", title: "Tiles" },
      { id: "gallery-severity", title: "Severity grid" },
      { id: "gallery-facts", title: "Facts" },
      { id: "gallery-aside-section", title: "Repeated parts of a page" },
      { id: "gallery-settings", title: "Settings" },
      { id: "gallery-regions", title: "Regions" },
    ],
  },
  {
    id: "actions",
    title: "Actions",
    entries: [
      { id: "gallery-buttons", title: "Buttons" },
      { id: "gallery-action-links", title: "Action links" },
      { id: "gallery-menus", title: "Menus and toggles" },
    ],
  },
  {
    id: "lists",
    title: "Lists and tables",
    entries: [
      { id: "gallery-count-links", title: "Count links" },
      { id: "gallery-rows", title: "List rows" },
      { id: "gallery-register-table", title: "Register table" },
      { id: "gallery-timeline", title: "Timeline" },
      { id: "gallery-pager", title: "Pager" },
    ],
  },
  {
    id: "forms",
    title: "Forms and pickers",
    entries: [
      { id: "gallery-fields", title: "Fields" },
      { id: "gallery-choices", title: "Choices and numbers" },
      { id: "gallery-pickers", title: "Pickers" },
      { id: "gallery-form-errors", title: "Form errors" },
    ],
  },
  {
    id: "overlays",
    title: "Overlays",
    entries: [
      { id: "gallery-dialogs", title: "Dialogs" },
      { id: "gallery-drawers", title: "Drawers" },
    ],
  },
  {
    id: "feedback",
    title: "Page states",
    entries: [
      { id: "gallery-not-set-up", title: "Not set up" },
      { id: "gallery-notices", title: "Notices" },
      { id: "gallery-empty-states", title: "Empty states" },
      { id: "gallery-page-failures", title: "Page failures" },
      { id: "gallery-full-page-states", title: "Full-page states" },
      { id: "gallery-page-skeletons", title: "Page skeletons" },
    ],
  },
];

/** One labelled example: what it shows on the left, the component on the right (stacked below 640 px). */
export function Specimen({ id, label, children }: { id: string; label: string; children: ReactNode }) {
  return (
    <div className="gallery-specimen" data-testid={id}>
      <Text type="supporting" color="secondary">{label}</Text>
      <div className="gallery-specimen-body">{children}</div>
    </div>
  );
}

/** A specimen that needs the whole width, such as a table or a page header: its label above it. */
export function WideSpecimen({ id, label, children }: { id: string; label: string; children: ReactNode }) {
  return (
    <div className="gallery-specimen gallery-specimen-wide" data-testid={id}>
      <Text type="supporting" color="secondary">{label}</Text>
      <div className="gallery-specimen-body">{children}</div>
    </div>
  );
}

/** One component family, the target of a side-navigation link. */
export function Group({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return (
    <section aria-labelledby={id} className="gallery-group" data-gallery-group={id}>
      <Heading level={2} id={id}>{title}</Heading>
      <VStack gap={2}>{children}</VStack>
    </section>
  );
}
