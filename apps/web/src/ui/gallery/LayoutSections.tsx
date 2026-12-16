import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { DateText } from "../DateText";
import { Identifier } from "../Identifier";
import { PageHeader } from "../PageHeader";
import { Person, personFact, type PersonRecord } from "../Person";
import { SortMenu } from "../SortMenu";
import { CountLinks } from "../layout/CountLinks";
import { Facts } from "../layout/Facts";
import { FilterBar, FilterSelector } from "../layout/FilterBar";
import { StatTile, TileGrid, WideTile } from "../layout/Grids";
import { InlineFacts } from "../layout/InlineFacts";
import { ItemLines } from "../layout/ItemLines";
import { RegisterTable } from "../layout/RegisterTable";
import { RingStatCard } from "../layout/RingStatCard";
import { FoldedRows, ListRow, RowSection, RowSections, RowSummary, Rows } from "../layout/Rows";
import { SettingRow, SettingRows } from "../layout/SettingRow";
import { SettingsGroup } from "../layout/SettingsGroup";
import { TimelineEntry } from "../layout/TimelineEntry";
import { ViewTabs } from "../layout/ViewTabs";
import { CheckResultBadge, type CheckResult } from "../status/CheckResultBadge";
import { DueText } from "../status/DueText";
import { LifecycleText } from "../status/LifecycleText";
import { Group, Specimen, WideSpecimen } from "./catalogue";

const priya: PersonRecord = { id: "mem_4k2p9", displayName: "Priya Shah", active: true };
const daniel: PersonRecord = { id: "mem_8d1x3", displayName: "Daniel Okafor", active: true };

type ControlRow = {
  id: string;
  code: string;
  title: string;
  owner: PersonRecord | null;
  result: CheckResult;
  due: string;
};

/** Synthetic controls of the example workspace; no real customer data. */
const controls: ControlRow[] = [
  { id: "ctl-1", code: "CC6.1", title: "Logical access is restricted to approved people", owner: priya, result: "passed", due: "2027-01-14" },
  { id: "ctl-2", code: "CC7.2", title: "Security events are monitored and triaged", owner: daniel, result: "failed", due: "2026-11-28" },
  { id: "ctl-3", code: "CC8.1", title: "Changes are reviewed before they reach production", owner: priya, result: "insufficient_evidence", due: "2026-12-22" },
  { id: "ctl-4", code: "A1.2", title: "Backups are restored and tested every quarter", owner: null, result: "not_run", due: "2027-02-01" },
];

const controlColumns: TableColumn<ControlRow>[] = [
  { key: "title", header: "Control", width: proportional(3, { minWidth: 0 }), renderCell: (row) => (
    <ItemLines lead={<Text>{row.title}</Text>} supporting={<Identifier value={row.code} label="control code" />} />
  ) },
  { key: "owner", header: "Owner", width: proportional(1.5, { minWidth: 0 }), renderCell: (row) => <Person person={row.owner} /> },
  { key: "result", header: "Result", width: proportional(1.5, { minWidth: 0 }), renderCell: (row) => <CheckResultBadge result={row.result} /> },
];

const controlNarrowColumns: TableColumn<ControlRow>[] = [
  { key: "title", header: "Control", renderCell: (row) => (
    <ItemLines lead={<Text>{row.title}</Text>} supporting={<CheckResultBadge result={row.result} size="supporting" />} />
  ) },
];

const tabs = [
  { id: "all", label: "All", href: "#gallery-tabs" },
  { id: "mine", label: "Mine", href: "#gallery-tabs" },
  { id: "failing", label: "Failing", href: "#gallery-tabs" },
  { id: "retired", label: "Retired", href: "#gallery-tabs" },
];

type SortKey = "due" | "title" | "result";
const sortOptions = [
  { value: "due" as const, label: "Due date" },
  { value: "title" as const, label: "Title" },
  { value: "result" as const, label: "Result" },
];

/** Page chrome: header, tabs, toolbar, tiles, facts and settings. */
export function PageLayoutGroups() {
  const [tab, setTab] = useState("all");
  const [secondaryTab, setSecondaryTab] = useState("overview");
  const [search, setSearch] = useState("");
  const [sort, setSort] = useState<SortKey>("due");
  const [ownerFilter, setOwnerFilter] = useState<string | null>(null);
  const [resultFilter, setResultFilter] = useState<string | null>("failed");
  const [scopeFilter, setScopeFilter] = useState<string>("active");
  return (
    <>
      <Group id="gallery-page-header" title="Page header">
        <WideSpecimen id="page-header-register" label="Register page: one primary, last">
          <PageHeader
            title="Controls"
            titleSize="section"
            primaryAction={<Button label="New control" variant="primary" />}
            secondaryActions={<Button label="Export" variant="secondary" />}
          />
        </WideSpecimen>
        <WideSpecimen id="page-header-record" label="Record page: description and a menu">
          <PageHeader
            title="Changes are reviewed before they reach production"
            titleSize="section"
            description={`Owned by ${personFact(priya)}`}
            secondaryActions={<MoreMenu label="Control actions" alignment="end" items={[{ label: "Retire control", onClick: () => undefined }]} />}
          />
        </WideSpecimen>
      </Group>

      <Group id="gallery-tabs" title="Tabs">
        <WideSpecimen id="tabs-primary" label="Primary, with a filter at the end">
          <ViewTabs
            label="Control views"
            tabs={tabs}
            currentId={tab}
            onSelect={setTab}
            end={<SortMenu options={sortOptions} value={sort} onChange={setSort} />}
          />
        </WideSpecimen>
        <WideSpecimen id="tabs-secondary" label="Secondary, inside a record">
          <ViewTabs
            label="Record sections"
            level="secondary"
            tabs={[
              { id: "overview", label: "Overview", href: "#gallery-tabs" },
              { id: "evidence", label: "Evidence", href: "#gallery-tabs", endContent: <Text type="supporting" color="secondary" hasTabularNumbers>4</Text> },
              { id: "history", label: "History", href: "#gallery-tabs" },
            ]}
            currentId={secondaryTab}
            onSelect={setSecondaryTab}
          />
        </WideSpecimen>
      </Group>

      <Group id="gallery-toolbar" title="Toolbar">
        <WideSpecimen id="toolbar-search-sort" label="Search, count and sort">
          <FilterBar
            label="Filter controls"
            count={<Text type="supporting" color="secondary" hasTabularNumbers>{search ? "1 of 4 controls" : "4 controls"}</Text>}
            endContent={<SortMenu options={sortOptions} value={sort} onChange={setSort} />}
          >
            <TextInput
              label="Search controls"
              isLabelHidden
              placeholder="Search controls"
              type="search"
              startIcon="search"
              hasClear
              value={search}
              onChange={setSearch}
            />
          </FilterBar>
        </WideSpecimen>
        <WideSpecimen id="toolbar-filters" label="Search, facet filters (one set), count and sort">
          <FilterBar
            label="Filter controls"
            count={<Text type="supporting" color="secondary" hasTabularNumbers>1 of 4 controls</Text>}
            endContent={<SortMenu options={sortOptions} value={sort} onChange={setSort} />}
          >
            <TextInput
              label="Search controls"
              isLabelHidden
              placeholder="Search controls"
              type="search"
              startIcon="search"
              hasClear
              value={search}
              onChange={setSearch}
            />
            <FilterSelector
              label="Scope"
              isLabelHidden
              options={[{ value: "active", label: "Active controls" }, { value: "all", label: "All controls" }]}
              value={scopeFilter}
              defaultValue="active"
              onChange={(value) => setScopeFilter(value ?? "active")}
            />
            <Selector
              label="Owner"
              isLabelHidden
              placeholder="Owner"
              hasClear
              options={[{ value: "priya", label: "Priya Shah" }, { value: "daniel", label: "Daniel Okafor" }]}
              value={ownerFilter}
              onChange={setOwnerFilter}
            />
            <Selector
              label="Result"
              isLabelHidden
              placeholder="Result"
              hasClear
              options={[{ value: "passed", label: "Passed" }, { value: "failed", label: "Failed" }]}
              value={resultFilter}
              onChange={setResultFilter}
            />
          </FilterBar>
        </WideSpecimen>
      </Group>

      <Group id="gallery-tiles" title="Tiles">
        <WideSpecimen id="tiles-grid" label="Stat tiles and a ring card">
          <TileGrid aria-label="Readiness">
            <StatTile label={<Text color="secondary">Controls passing</Text>} value={<Text type="large" hasTabularNumbers>18 of 24</Text>} facts={["3 failing", "3 not run"]} />
            <StatTile
              label={<Text color="secondary">SOC 2 readiness</Text>}
              progress={{ label: "SOC 2 readiness", value: 62, max: 100, isLabelHidden: true }}
              facts={["62%", "31 of 50 criteria"]}
            />
            <RingStatCard
              label={<Text color="secondary">Checks passing</Text>}
              ring={{ value: 41, max: 48, centre: 41, caption: "of 48", label: "Checks passing: 41 of 48" }}
              context={["5 failed", "2 insufficient evidence"].map((fact) => <Text key={fact} color="secondary">{fact}</Text>)}
            />
          </TileGrid>
        </WideSpecimen>
        <WideSpecimen id="tiles-wide" label="Wide tile: one fact across the row">
          <TileGrid aria-label="Next audit">
            <WideTile label={<Text color="secondary">Next audit</Text>} value={<DateText value="2027-03-01" />} facts={["SOC 2 Type II"]} />
          </TileGrid>
        </WideSpecimen>
      </Group>

      <Group id="gallery-facts" title="Facts">
        <WideSpecimen id="facts-page" label="Page strip">
          <Facts
            aria-label="Control facts"
            items={[
              { label: "Owner", value: <Person person={priya} /> },
              { label: "Result", value: <CheckResultBadge result="failed" /> },
              { label: "Due", value: <DueText date="2026-11-28" state="overdue" /> },
              { label: "State", value: <LifecycleText kind="record" state="active" /> },
            ]}
          />
        </WideSpecimen>
        <Specimen id="facts-peek" label="Peek: label beside value">
          <Facts
            placement="peek"
            aria-label="Vendor facts"
            items={[
              { label: "Owner", value: <Person person={daniel} /> },
              { label: "Reviewed", value: <DateText value="2026-11-20" /> },
              { label: "Closure timeliness", value: <Text>Within 30 days</Text> },
            ]}
          />
        </Specimen>
        <Specimen id="facts-stack" label="Stack: label over value">
          <Facts
            placement="stack"
            aria-label="Token facts"
            items={[
              { label: "Created", value: <DateText value="2026-12-01T10:30:00Z" withTime /> },
              { label: "Empty values close up", value: null },
              { label: "Scope", value: <Text>Upload evidence</Text> },
            ]}
          />
        </Specimen>
      </Group>

      <Group id="gallery-settings" title="Settings">
        <WideSpecimen id="settings-group" label="Group of setting rows">
          <SettingsGroup title="Notifications" description="What the workspace sends to its members.">
            <SettingRows aria-label="Notification settings">
              <SettingRow label="Weekly digest" description="Sent on Monday morning." value={<Text>On</Text>} />
              <SettingRow label="Failing checks" value={<Button label="Change" variant="secondary" />} />
            </SettingRows>
          </SettingsGroup>
        </WideSpecimen>
      </Group>
    </>
  );
}

/** Values joined on one quiet line. */
export function InlineFactsGroup() {
  return (
    <Group id="gallery-inline-facts" title="Inline facts">
      <Specimen id="inline-facts-dot" label="Meta line, at most three facts">
        <InlineFacts items={[personFact(priya), <DateText key="d" value="2026-12-03" />, "CC8.1"]} />
      </Specimen>
      <Specimen id="inline-facts-body" label="Body size, spaced">
        <InlineFacts tone="body" separator="space" items={["5 failed", "2 insufficient evidence"]} />
      </Specimen>
    </Group>
  );
}

/** Counts, rows, the register table and history entries. */
export function ListGroups() {
  const [current, setCurrent] = useState<string | null>("ctl-2");
  return (
    <>
      <Group id="gallery-count-links" title="Count links">
        <Specimen id="count-links" label="Counts above a list">
          <CountLinks
            aria-label="Controls by result"
            items={[
              { id: "failed", label: "Failed", count: 3, href: "#gallery-count-links" },
              { id: "insufficient", label: "Insufficient evidence", count: 2, href: "#gallery-count-links", isCurrent: true },
              { id: "not-run", label: "Not run", count: 0, href: "#gallery-count-links" },
            ]}
          />
        </Specimen>
      </Group>

      <Group id="gallery-rows" title="List rows">
        <WideSpecimen id="rows-records" label="Whole row is the link, status at the end">
          <Rows aria-label="Controls">
            {controls.map((row) => (
              <ListRow
                key={row.id}
                title={row.title}
                status={<CheckResultBadge result={row.result} />}
                meta={<InlineFacts items={[row.code, row.owner ? personFact(row.owner) : "No owner"]} />}
                date={<DateText value={row.due} />}
                onActivate={() => setCurrent(row.id)}
                isCurrent={current === row.id}
                menu={<MoreMenu label={`Actions for ${row.code}`} alignment="end" items={[
                  { label: "Assign owner", onClick: () => undefined },
                  { label: "Retire control", onClick: () => undefined },
                ]} />}
              />
            ))}
          </Rows>
        </WideSpecimen>
        <WideSpecimen id="rows-folded" label="Folded rows">
          <FoldedRows label="2 retired controls">
            <Rows aria-label="Retired controls">
              <ListRow title="Paper access logs are kept for a year" meta="CC6.4" />
              <ListRow title="Visitors sign in at reception" meta="CC6.5" />
            </Rows>
          </FoldedRows>
        </WideSpecimen>
      </Group>

      <Group id="gallery-register-table" title="Register table">
        <WideSpecimen id="register-table" label="Records">
          <RegisterTable
            kind="records"
            aria-label="Controls"
            data={controls}
            idKey="id"
            columns={controlColumns}
            narrowColumns={controlNarrowColumns}
          />
        </WideSpecimen>
        <WideSpecimen id="register-table-list" label="One-column list in groups (RowSummary rows in RowSections)">
          <RowSections>
            <RowSection label={<CheckResultBadge result="failed" />} count={2}>
              <RegisterTable
                kind="records"
                aria-label="Failed controls"
                data={controls.slice(0, 2)}
                idKey="id"
                isOneColumnList
                columns={[{
                  key: "title",
                  header: "Control",
                  width: proportional(1, { minWidth: 0 }),
                  renderCell: (row: ControlRow) => (
                    <RowSummary
                      title={<a href="#gallery-register-table">{row.title}</a>}
                      status={<CheckResultBadge result={row.result} />}
                      meta={<InlineFacts items={[row.code, row.owner ? personFact(row.owner) : "No owner", <DateText key="due" value={row.due} />]} />}
                    />
                  ),
                }]}
              />
            </RowSection>
            <RowSection label={<CheckResultBadge result="passed" />} count={14} defaultIsOpen={false}>
              <Text color="secondary">Folded rows.</Text>
            </RowSection>
          </RowSections>
        </WideSpecimen>
        <WideSpecimen id="register-table-empty" label="No rows: one line where the first row would be">
          <RegisterTable
            kind="records"
            aria-label="Controls with no owner"
            data={[] as ControlRow[]}
            idKey="id"
            columns={controlColumns}
            narrowColumns={controlNarrowColumns}
            emptyState={<Text color="secondary">Every control has an owner.</Text>}
          />
        </WideSpecimen>
      </Group>

      <Group id="gallery-timeline" title="Timeline">
        <WideSpecimen id="timeline-entry" label="Revision with changes">
          <TimelineEntry
            title="Revision 3"
            status={<LifecycleText kind="record" state="active" />}
            meta={[personFact(priya), <DateText key="d" value="2026-12-03T09:00:00Z" withTime />]}
            changes={[
              { key: "owner", label: "Owner", before: <Person person={daniel} />, after: <Person person={priya} /> },
              { key: "due", label: "Due", before: <DateText value="2026-12-01" />, after: <DateText value="2026-12-22" /> },
            ]}
          >
            <Text>Owner changed after the team reorganisation.</Text>
          </TimelineEntry>
        </WideSpecimen>
        <WideSpecimen id="timeline-no-changes" label="Nothing changed">
          <TimelineEntry title="Revision 2" meta={[personFact(daniel), <DateText key="d" value="2026-11-20" />]} changes={[]} noChanges="Nothing shown here changed." />
        </WideSpecimen>
      </Group>
    </>
  );
}
