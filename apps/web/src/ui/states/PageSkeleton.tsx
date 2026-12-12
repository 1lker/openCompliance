import { Divider } from "@astryxdesign/core/Divider";
import { HStack } from "@astryxdesign/core/HStack";
import { Skeleton, type SkeletonRadius } from "@astryxdesign/core/Skeleton";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { useIsNarrow } from "../breakpoints";
import { Page } from "../layout/Page";
import { useIsInsidePage, useIsPageHeaderShown, useShellPageContext } from "../layout/PageContext";
import { SplitView } from "../layout/SplitView";
import "../ui.css";

function Bar({
  width = "100%",
  height = 4,
  radius = 1,
}: {
  width?: string;
  height?: number;
  radius?: SkeletonRadius;
}) {
  return (
    <Skeleton
      width={width}
      height={`var(--spacing-${height})`}
      radius={radius}
    />
  );
}

function SkeletonRows({ count }: { count: number }) {
  return (
    <VStack gap={0}>
      {Array.from({ length: count }, (_, index) => (
        <VStack key={index} gap={0}>
          {index > 0 && <Divider />}
          <div className="oc-skeleton-row">
            <VStack gap={1}>
              <Bar width={index % 2 === 0 ? "min(82%, 15rem)" : "min(68%, 12.5rem)"} />
              <Bar width={index % 2 === 0 ? "min(58%, 10rem)" : "min(50%, 8.5rem)"} height={3} />
            </VStack>
            <Bar width="min(100%, 5.5rem)" height={5} radius="rounded" />
          </div>
        </VStack>
      ))}
    </VStack>
  );
}

const FILTER_BAR_WIDTHS = ["7rem", "7rem", "9.5rem", "6.5rem", "8rem"] as const;

/** Companion placeholder for a register's FilterBar (DESIGN.md §4.9). */
function RegisterFilterSkeleton({ filters, hasSearch }: { filters: number; hasSearch: boolean }) {
  const narrow = useIsNarrow();
  const count = Math.max(0, filters);
  if (narrow) {
    return (
      <VStack gap={3} aria-hidden="true">
        <VStack gap={2}>
          {Array.from({ length: count + (hasSearch ? 1 : 0) }, (_, index) => (
            <Bar key={index} height={11} />
          ))}
        </VStack>
        <Bar width="5.5rem" height={4} />
      </VStack>
    );
  }
  return (
    <HStack gap={3} wrap="wrap" vAlign="center" justify="between" aria-hidden="true">
      <HStack gap={3} wrap="wrap" vAlign="center">
        {hasSearch && <Skeleton width="min(100%, 16.5rem)" height="var(--size-element-md)" radius={1} />}
        {Array.from({ length: count }, (_, index) => (
          <Skeleton
            key={index}
            width={FILTER_BAR_WIDTHS[index % FILTER_BAR_WIDTHS.length]}
            height="var(--size-element-md)"
            radius={1}
          />
        ))}
      </HStack>
      <Bar width="5.5rem" height={3} />
    </HStack>
  );
}

/**
 * Companion skeleton for an overview page: two regions, each a heading row over its rows. No tiles or cards, because
 * no overview page draws them.
 */
function OverviewSkeletonBody() {
  return (
    <VStack gap={6}>
      {["min(75%, 9.5rem)", "min(75%, 10.5rem)"].map((headingWidth, index) => (
        <VStack key={index} gap={4}>
          <HStack gap={2} justify="between" vAlign="center">
            <Bar width={headingWidth} height={6} />
            <Bar width="min(45%, 7rem)" height={3} />
          </HStack>
          <SkeletonRows count={index === 0 ? 3 : 5} />
        </VStack>
      ))}
    </VStack>
  );
}

/** Companion skeleton for a check detail pane inside Evidence split view. */
export function CheckDetailSkeletonBody() {
  return (
    <VStack gap={6}>
      <VStack gap={2}>
        <Bar width="min(82%, 17rem)" height={6} />
        <HStack gap={2}>
          <Bar width="6.5rem" height={5} radius="rounded" />
          <Bar width="8rem" height={5} radius={1} />
        </HStack>
        <VStack gap={1}>
          <Bar width="94%" />
          <Bar width="68%" />
        </VStack>
      </VStack>
      <HStack gap={6} wrap="wrap">
        <VStack gap={1}>
          <Bar width="5rem" height={3} />
          <Bar width="11rem" />
        </VStack>
        <VStack gap={1}>
          <Bar width="4.5rem" height={3} />
          <Bar width="12rem" />
        </VStack>
      </HStack>
      <Divider />
      <VStack gap={2}>
        <Bar width="var(--spacing-12)" height={5} />
        <Bar width="92%" />
      </VStack>
      <Divider />
      <VStack gap={3}>
        <Bar width="min(70%, 8.5rem)" height={5} />
        <SkeletonRows count={2} />
      </VStack>
    </VStack>
  );
}

/** Companion skeleton for a connection page (facts + tests table + access). */
export function ConnectionSkeletonBody() {
  return (
    <VStack gap={6}>
      <HStack gap={6} wrap="wrap">
        {[0, 1, 2, 3].map((index) => (
          <VStack key={index} gap={1}>
            <Bar width="5rem" height={3} />
            <Bar width="9rem" />
          </VStack>
        ))}
      </HStack>
      <VStack gap={4}>
        <Bar width="min(80%, 10rem)" height={6} />
        <SkeletonRows count={4} />
      </VStack>
    </VStack>
  );
}

/** The placeholder row of a record's tabs, as wide as a few short tab labels. */
function TabsSkeleton() {
  return (
    <HStack gap={4} vAlign="center" aria-hidden="true">
      {["4.5rem", "5.5rem", "4rem", "5rem"].map((width, index) => <Bar key={index} width={width} height={5} />)}
    </HStack>
  );
}

/**
 * Companion skeleton for a record page: title, facts, tabs, region rows. Record pages draw no description, so it has
 * no description bar. `breadcrumb` and `title` are false when the page around it already draws them (a record page
 * that keeps its real breadcrumbs while it loads, or a `Page` header), so nothing shows twice.
 */
export function RecordSkeletonBody({
  breadcrumb = true,
  title = true,
  tabs = false,
}: {
  breadcrumb?: boolean;
  title?: boolean;
  tabs?: boolean;
} = {}) {
  return (
    <VStack gap={6}>
      {(breadcrumb || title) && (
        <VStack gap={2}>
          {breadcrumb && <Bar width="min(40%, 10rem)" height={3} />}
          {title && <Bar width="min(65%, 22rem)" height={7} />}
        </VStack>
      )}
      <HStack gap={6} wrap="wrap">
        {[0, 1, 2, 3, 4].map((index) => (
          <VStack key={index} gap={1}>
            <Bar width="5rem" height={3} />
            <Bar width="8rem" />
          </VStack>
        ))}
      </HStack>
      {tabs && <TabsSkeleton />}
      <SkeletonRows count={4} />
    </VStack>
  );
}

/** Companion skeleton for a short form page (heading, 3 label/input pairs, action row). */
export function FormSkeletonBody() {
  return (
    <VStack gap={6}>
      <VStack gap={2}>
        <Bar width="min(65%, 16rem)" height={6} />
        <Bar width="min(90%, 26rem)" height={4} />
      </VStack>
      <VStack gap={4}>
        {["min(40%, 8rem)", "min(45%, 10rem)", "min(35%, 7rem)"].map((labelWidth, index) => (
          <VStack key={index} gap={2}>
            <Bar width={labelWidth} height={3} />
            <Bar width="100%" height={10} />
          </VStack>
        ))}
      </VStack>
      <HStack gap={2} justify="end">
        <Bar width="min(35%, 6rem)" height={10} />
        <Bar width="min(45%, 8rem)" height={10} />
      </HStack>
    </VStack>
  );
}

/** Companion skeleton inside a peek drawer (`InfoDrawer` / `PeekPanel`). */
export function PeekSkeleton({ label }: { label: string }) {
  return (
    <VStack gap={4} role="status" aria-busy="true" aria-label={label}>
      <VStack gap={2}>
        {[0, 1, 2, 3].map((item) => <Bar key={item} height={6} />)}
      </VStack>
      <Bar height={12} />
      <Divider />
      <VStack gap={2}>
        {[0, 1, 2, 3, 4].map((item) => <Bar key={item} height={8} />)}
      </VStack>
    </VStack>
  );
}

/** Inline skeleton for a region or section while its own query loads. */
export function RegionSkeleton({
  as = "div",
  label,
  rows = 3,
}: {
  as?: "div" | "ul" | "ol";
  label: string;
  rows?: number;
}) {
  if (as === "ul" || as === "ol") {
    return (
      <>
        <VisuallyHidden role="status" aria-label={label}>{label}</VisuallyHidden>
        <VStack as={as} gap={2} aria-busy="true" aria-label={label} className="oc-divider-rows">
          {Array.from({ length: rows }, (_, index) => (
            <li key={index}><Bar height={10} /></li>
          ))}
        </VStack>
      </>
    );
  }
  return (
    <VStack gap={2} aria-busy="true" aria-label={label}>
      <VisuallyHidden role="status" aria-label={label}>{label}</VisuallyHidden>
      {Array.from({ length: rows }, (_, index) => (
        <Bar key={index} height={10} />
      ))}
    </VStack>
  );
}

/**
 * Placeholder rows for a `DividerRows` list, or a table read as one, while it loads. The rows keep the list's own row
 * padding and dividers and give each line of text its line box (`--spacing-5`; the two lines of an item sit `gap={1}`
 * apart, as in `ItemLines`), so the region is as tall as the rows that replace it. `header` adds one single-line row
 * for a table's column headings.
 */
export function DividerRowsSkeleton({
  as = "ul",
  kind = "records",
  label,
  rows,
  lines = 2,
  header = false,
}: {
  as?: "ul" | "ol";
  kind?: "records" | "log";
  label: string;
  rows: number;
  lines?: 1 | 2;
  header?: boolean;
}) {
  return (
    <>
      <VisuallyHidden role="status" aria-label={label}>{label}</VisuallyHidden>
      <VStack as={as} gap={0} aria-busy="true" aria-label={label} className="oc-divider-rows" data-rows-kind={kind}>
        {header && (
          <li className="oc-divider-row">
            <VStack aria-hidden="true">
              <Bar width="min(40%, 8.5rem)" height={5} />
            </VStack>
          </li>
        )}
        {Array.from({ length: rows }, (_, index) => (
          <li key={index} className="oc-divider-row">
            <VStack gap={1} aria-hidden="true">
              <Bar width={index % 2 === 0 ? "min(82%, 15rem)" : "min(68%, 12.5rem)"} height={5} />
              {lines === 2 && <Bar width={index % 2 === 0 ? "min(58%, 10rem)" : "min(50%, 8.5rem)"} height={5} />}
            </VStack>
          </li>
        ))}
      </VStack>
    </>
  );
}

/** Single-line inline row skeleton (e.g. a review's remediation item) matching a 28 px (`--spacing-7`) row height. */
export function InlineRowSkeleton({ label }: { label: string }) {
  return (
    <HStack gap={3} vAlign="center" justify="between" aria-busy="true">
      <VisuallyHidden role="status">{label}</VisuallyHidden>
      <HStack gap={4} vAlign="center" wrap="wrap" aria-hidden="true">
        <Bar width="3.5rem" height={6} />
        <Bar width="9.5rem" height={6} />
        <Bar width="7rem" height={6} />
      </HStack>
      <HStack aria-hidden="true">
        <Bar width="var(--spacing-7)" height={7} radius={1} />
      </HStack>
    </HStack>
  );
}

/** Single-line inline text skeleton matching body line height (`--spacing-5`) for metadata values. */
export function InlineTextSkeleton({ label }: { label: string }) {
  return (
    <span role="status" aria-busy="true" aria-label={label}>
      <Bar width="8.5rem" height={5} />
    </span>
  );
}

/** Decorative loading bar for an individual cell inside a table that already announces busy state. */
export function CellPendingSkeleton() {
  return (
    <span aria-hidden="true">
      <Bar width="var(--spacing-12)" height={3} radius="rounded" />
    </span>
  );
}

/** Small standalone loading bar (e.g. initial session verification). Omit `label` for decorative placeholders. */
export function EntryPendingSkeleton({ label }: { label?: string }) {
  if (!label || !label.trim()) {
    return <CellPendingSkeleton />;
  }
  return (
    <PendingBox label={label}>
      <Bar width="var(--spacing-12)" height={3} radius="rounded" />
    </PendingBox>
  );
}

export function PendingBox({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <VisuallyHidden role="status" aria-label={label}>{label}</VisuallyHidden>
      <div aria-busy="true">
        <div aria-hidden="true">{children}</div>
      </div>
    </div>
  );
}

export type PageSkeletonKind = "register" | "record" | "connection" | "overview" | "split" | "settings" | "form";

/**
 * Full-page companion skeleton (DESIGN 5.1 `PageSkeleton`), in the same layout as the page it stands for, so nothing
 * moves when the data lands.
 * Automatically wraps itself in a `Page` frame when rendered as a top-level route pending state,
 * or renders only its body when already inside a `Page`.
 */
export function PageSkeleton({
  kind,
  label,
  rows = 5,
  filters,
  hasSearch = true,
  hideHeader = false,
  tabs = false,
}: {
  kind: PageSkeletonKind;
  label: string;
  rows?: number;
  /** How many controls follow the search in the register's header `FilterBar`; leave it out for a register that has none there. */
  filters?: number;
  /** Whether that `FilterBar` starts with a search field. */
  hasSearch?: boolean;
  hideHeader?: boolean;
  /** For `kind="record"`: the loaded record shows tabs under its facts, so the skeleton holds their row. */
  tabs?: boolean;
}) {
  const insidePage = useIsInsidePage();
  const hostHeaderShown = useIsPageHeaderShown();
  const shell = useShellPageContext();
  // The real header is drawn by the `Page` around the skeleton, or by the skeleton's own `Page` from the shell's title;
  // a record page that hides its header while it loads still draws its real breadcrumbs above the skeleton. The
  // record body leaves out whatever is already drawn.
  const headerShown = insidePage ? hostHeaderShown : !hideHeader && shell?.header?.title !== undefined;

  if (kind === "split") {
    // The list and the reading pane in the same `SplitView` the loaded page uses: side by side from 1024 px, stacked
    // below it.
    const split = (
      <SplitView
        embedded={insidePage}
        detailLabel={label}
        list={(
          <PendingBox label={label}>
            <SkeletonRows count={rows} />
          </PendingBox>
        )}
        detail={(
          <div aria-hidden="true">
            <CheckDetailSkeletonBody />
          </div>
        )}
      />
    );
    if (insidePage) return split;
    return <Page type="split" hideHeader={hideHeader}>{split}</Page>;
  }

  const body = (
    <PendingBox label={label}>
      {kind === "overview" ? (
        <OverviewSkeletonBody />
      ) : kind === "connection" ? (
        <ConnectionSkeletonBody />
      ) : kind === "record" ? (
        <RecordSkeletonBody breadcrumb={!insidePage && !headerShown} title={!headerShown} tabs={tabs} />
      ) : kind === "form" ? (
        <FormSkeletonBody />
      ) : (
        <SkeletonRows count={rows} />
      )}
    </PendingBox>
  );

  if (insidePage) return body;
  return (
    <Page
      type={kind}
      toolbar={kind === "register" && filters !== undefined ? <RegisterFilterSkeleton filters={filters} hasSearch={hasSearch} /> : undefined}
      hideHeader={hideHeader}
    >
      {body}
    </Page>
  );
}
