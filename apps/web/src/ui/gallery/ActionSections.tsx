import { Button } from "@astryxdesign/core/Button";
import { DropdownMenu, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";
import { Icon } from "@astryxdesign/core/Icon";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { ToggleButton } from "@astryxdesign/core/ToggleButton";
import { useState } from "react";
import { PageHeader } from "../PageHeader";
import { PageHeaderMenu } from "../pageHeaderActions";
import { Region } from "../Region";
import { SortMenu } from "../SortMenu";
import { ActionLink } from "../layout/ActionLink";
import { Actions } from "../layout/Actions";
import { OverlayFooterActions } from "../overlay/OverlayFooterActions";
import { Group, Specimen, WideSpecimen } from "./catalogue";

const noop = () => undefined;
const sortOptions = [
  { value: "due", label: "Due date" },
  { value: "title", label: "Title" },
] as const;

/** Buttons, links that act and the menus and toggles around them (DESIGN.md §4.4, §4.6): one specimen per rule. */
export function ActionGroups() {
  const [sort, setSort] = useState<"due" | "title">("due");
  const [view, setView] = useState("list");
  const [pressed, setPressed] = useState("all");
  return (
    <>
      <Group id="gallery-buttons" title="Buttons">
        <Specimen id="gallery-button-variants" label="Primary, secondary, ghost with an icon, destructive">
          <Actions>
            <Button label="Save control" variant="primary" onClick={noop} />
            <Button label="Export" variant="secondary" onClick={noop} />
            <Button label="Clear filters" variant="ghost" icon={<Icon icon="close" />} onClick={noop} />
            <Button label="Delete token" variant="destructive" onClick={noop} />
          </Actions>
        </Specimen>
        <Specimen id="gallery-button-states" label="Disabled and busy">
          <Actions>
            <Button label="Save control" variant="primary" isDisabled onClick={noop} />
            <Button label="Export" variant="secondary" isDisabled onClick={noop} />
            <Button label="Saving" variant="primary" isLoading onClick={noop} />
          </Actions>
        </Specimen>
        <Specimen id="gallery-button-sizes" label="Sizes: sm 28, md 32, lg 36">
          <Actions>
            <Button label="Small" size="sm" onClick={noop} />
            <Button label="Medium" size="md" onClick={noop} />
            <Button label="Large" size="lg" onClick={noop} />
          </Actions>
        </Specimen>
        <Specimen id="gallery-button-icons" label="Icon before a create label, chevron after a menu, icon only">
          <Actions>
            <Button label="New control" variant="primary" icon={<Icon icon="oc:add" />} onClick={noop} />
            <DropdownMenu button={{ label: "Export", variant: "secondary" }}>
              <DropdownMenuItem label="Download CSV" onClick={noop} />
              <DropdownMenuItem label="Export PDF" onClick={noop} />
            </DropdownMenu>
            <Button label="Copy link" variant="ghost" isIconOnly icon={<Icon icon="copy" />} tooltip="Copy link" onClick={noop} />
          </Actions>
        </Specimen>
        <WideSpecimen id="gallery-button-header" label="Page header: secondary, menu, primary">
          <PageHeader
            title="Controls"
            primaryAction={<Button data-create-action="true" label="New control" variant="primary" onClick={noop} />}
            secondaryActions={(
              <>
                <Button label="Export" variant="secondary" onClick={noop} />
                <PageHeaderMenu label="More actions for Controls" items={[{ label: "Import controls", onClick: noop }]} />
              </>
            )}
          />
        </WideSpecimen>
        <Specimen id="gallery-button-footer" label="Drawer and dialog footer">
          <OverlayFooterActions
            cancelAction={<Button label="Cancel" variant="ghost" onClick={noop} />}
            secondaryActions={<Button label="Save draft" variant="secondary" onClick={noop} />}
            primaryAction={<Button label="Save control" variant="primary" onClick={noop} />}
          />
        </Specimen>
      </Group>
      <Group id="gallery-action-links" title="Action links">
        <Specimen id="gallery-action-link-forward" label="A next step that goes somewhere">
          <Actions>
            <ActionLink href="#gallery-action-links" label="View all" />
            <ActionLink href="#gallery-action-links" label="Review gaps" />
          </Actions>
        </Specimen>
        <Specimen id="gallery-action-link-back" label="Back to a list, and an outside page">
          <Actions>
            <ActionLink href="#gallery-action-links" label="Back to vendors" />
            <ActionLink href="https://example.com" label="Setup guide" isExternal />
          </Actions>
        </Specimen>
        <WideSpecimen id="gallery-action-link-region" label="At the end of a region's title row">
          <Region title="Recent activity" meta="12 events" actions={<ActionLink href="#gallery-action-links" label="View all" />}>
            <span>Region body content sits below the heading row.</span>
          </Region>
        </WideSpecimen>
      </Group>
      <Group id="gallery-menus" title="Menus and toggles">
        <Specimen id="gallery-more-menu" label="Row menu and header menu">
          <Actions>
            <MoreMenu label="Actions for CC6.1" alignment="end" items={[
              { label: "Edit control", onClick: noop },
              { type: "divider" },
              { label: "Retire control", variant: "destructive", onClick: noop },
            ]} />
            <PageHeaderMenu label="More actions for Controls" items={[{ label: "Import controls", onClick: noop }]} />
          </Actions>
        </Specimen>
        <Specimen id="gallery-sort-menu" label="Sort menu">
          <SortMenu options={sortOptions} value={sort} onChange={setSort} />
        </Specimen>
        <Specimen id="gallery-segmented" label="Segmented control">
          <SegmentedControl label="View" value={view} onChange={setView}>
            <SegmentedControlItem value="list" label="List" />
            <SegmentedControlItem value="matrix" label="Matrix" />
            <SegmentedControlItem value="board" label="Board" />
          </SegmentedControl>
        </Specimen>
        <Specimen id="gallery-toggle" label="Toggle buttons">
          <Actions>
            {(["all", "cloud", "identity"] as const).map((key) => (
              <ToggleButton key={key} label={key === "all" ? "All" : key === "cloud" ? "Cloud" : "Identity"}
                isPressed={pressed === key} onPressedChange={() => setPressed(key)} />
            ))}
          </Actions>
        </Specimen>
      </Group>
    </>
  );
}
