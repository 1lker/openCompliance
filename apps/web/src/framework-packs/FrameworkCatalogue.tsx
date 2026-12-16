import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { ToggleButton } from "@astryxdesign/core/ToggleButton";
import { useState, type ReactNode } from "react";
import { CatalogueCard, ContentStack, EmptyState, InlineRow, Region, TileGrid } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { entryPack, entryRequirementCount, type FrameworkEntry } from "./frameworkFamilies";
import { formatPackEdition } from "./pack-display";
import type { PackSummary } from "./transport";

const categories = ["Security", "Privacy", "AI", "Sector", "Regional"] as const;
type Category = typeof categories[number];
/** The last section: the frameworks no category lists, such as a workspace's own. */
const OTHER = "Other";

type Listing = { description: string; categories: Category[] };

const listings = new Map<string, Listing>([
  ["aicpa-soc2-security", { description: "System access and safeguards", categories: ["Security"] }],
  ["aicpa-soc2-availability", { description: "Service uptime and recovery", categories: ["Security"] }],
  ["aicpa-soc2-confidentiality", { description: "Protecting confidential data", categories: ["Security", "Privacy"] }],
  ["aicpa-soc2-privacy", { description: "Handling personal information", categories: ["Privacy"] }],
  ["aicpa-soc2-processing-integrity", { description: "Accurate, complete processing", categories: ["Security"] }],
  ["au-essential-eight", { description: "Australian cyber safeguards", categories: ["Security", "Regional"] }],
  ["ccpa-cpra", { description: "California consumer privacy", categories: ["Privacy", "Regional"] }],
  ["cmmc", { description: "US defense supplier security", categories: ["Security", "Sector", "Regional"] }],
  ["eu-ai-act", { description: "EU rules for AI systems", categories: ["AI", "Regional"] }],
  ["eu-cra", { description: "EU digital product security", categories: ["Security", "Regional"] }],
  ["eu-dora", { description: "EU financial sector resilience", categories: ["Sector", "Regional"] }],
  ["eu-gdpr", { description: "EU personal data protection", categories: ["Privacy", "Regional"] }],
  ["eu-nis2", { description: "EU critical sector security", categories: ["Security", "Sector", "Regional"] }],
  ["fedramp", { description: "US federal cloud security", categories: ["Security", "Sector", "Regional"] }],
  ["ftc-safeguards", { description: "Financial customer data security", categories: ["Privacy", "Sector", "Regional"] }],
  ["hipaa-security-rule", { description: "Electronic health data security", categories: ["Security", "Privacy", "Sector", "Regional"] }],
  ["iso-iec-27001", { description: "Information security management", categories: ["Security"] }],
  ["nist-ai-rmf", { description: "Managing AI risks", categories: ["AI"] }],
  ["nist-csf", { description: "Cybersecurity risk management", categories: ["Security"] }],
  ["nist-sp-800-171", { description: "Controlled unclassified data", categories: ["Security", "Sector"] }],
  ["nist-sp-800-53", { description: "Security and privacy controls", categories: ["Security", "Privacy"] }],
  ["nydfs-500", { description: "New York financial cybersecurity", categories: ["Security", "Sector", "Regional"] }],
  ["pci-dss", { description: "Payment card data security", categories: ["Security", "Sector"] }],
  ["tr-big-rehberi", { description: "Türkiye’s public sector security", categories: ["Security", "Regional", "Sector"] }],
  ["tr-kvkk", { description: "Personal data protection in Türkiye", categories: ["Privacy", "Regional"] }],
  ["uk-cyber-essentials", { description: "UK baseline cyber safeguards", categories: ["Security", "Regional"] }],
  ["uk-gdpr", { description: "UK personal data protection", categories: ["Privacy", "Regional"] }],
]);

function listing(pack: PackSummary) {
  return pack.origin === "shipped" ? listings.get(pack.framework) : undefined;
}

function entryListing(entry: FrameworkEntry): Listing | undefined {
  if (entry.kind === "family") return { description: entry.family.description, categories: ["Security"] };
  return listing(entry.pack);
}

function entryText(entry: FrameworkEntry) {
  if (entry.kind === "family") {
    return [entry.family.name, entry.family.description, entry.family.partsLabel, ...entry.members.map((member) => member.label)];
  }
  const { pack } = entry;
  return [pack.name, pack.edition, formatPackEdition(pack), listing(pack)?.description];
}

export function matchesCatalogue(entry: FrameworkEntry, needle: string) {
  return !needle || entryText(entry).some((value) => value?.toLowerCase().includes(needle));
}

/** The category a framework is listed under: the first its listing names, or Other. */
function primaryCategory(entry: FrameworkEntry): Category | typeof OTHER {
  return entryListing(entry)?.categories[0] ?? OTHER;
}

function description(entry: FrameworkEntry) {
  return entryListing(entry)?.description
    ?? (entry.kind === "pack" && entry.pack.origin === "custom" ? "Workspace-defined requirements" : "Framework requirements");
}

function meta(entry: FrameworkEntry) {
  const count = entryRequirementCount(entry);
  const mapped = entry.kind === "pack" ? entry.pack.mappedRequirementCount : 0;
  const requirements = mapped > 0 ? `${mapped} of ${count} have a control` : `${count} ${count === 1 ? "requirement" : "requirements"}`;
  if (entry.kind === "family") return `${entry.members.length} categories · ${requirements}`;
  const origin = entry.pack.origin === "custom" ? "Custom pack" : entry.pack.assignedIdentifiers ? "Open Compliance identifiers" : undefined;
  return [formatPackEdition(entry.pack), requirements, origin].filter(Boolean).join(" · ");
}

export type CatalogueDesign = "a" | "b";

type Props = {
  entries: FrameworkEntry[];
  search: ReactNode;
  onClear: () => void;
  /** A search term is set. */
  isSearching: boolean;
  onPreview: (pack: PackSummary) => void;
  onAdd: (entry: FrameworkEntry) => void;
  design: CatalogueDesign;
};

function EntryCard({ entry, onPreview, onAdd }: { entry: FrameworkEntry; onPreview: Props["onPreview"]; onAdd: Props["onAdd"] }) {
  const pack = entryPack(entry);
  const name = entry.kind === "family" ? entry.family.name : entry.pack.name;
  return (
    <CatalogueCard
      mark={pack ? <Mark kind="framework" id={pack.framework} size="lg">{null}</Mark> : null}
      name={name}
      nameLink={pack ? (
        <Link href="#" color="inherit" onClick={(event) => { event.preventDefault(); onPreview(pack); }}>{name}</Link>
      ) : undefined}
      meta={meta(entry)}
      description={description(entry)}
      action={<Button variant="secondary" label="Add" aria-label={`Add ${name}`} onClick={() => onAdd(entry)} />}
    />
  );
}

export function FrameworkCatalogue({ entries, search, onClear, isSearching, onPreview, onAdd, design }: Props) {
  const [category, setCategory] = useState<Category | typeof OTHER>();
  const shown = design === "a" && category ? entries.filter((entry) => primaryCategory(entry) === category) : entries;
  const present = ([...categories, OTHER] as (Category | typeof OTHER)[]).filter((name) => entries.some((entry) => primaryCategory(entry) === name));
  const grid = (list: FrameworkEntry[], label: string) => (
    <TileGrid maxColumns={2} aria-label={label}>
      {list.map((entry) => <EntryCard key={entry.key} entry={entry} onPreview={onPreview} onAdd={onAdd} />)}
    </TileGrid>
  );
  const empty = isSearching || category ? (
    <EmptyState variant="no-results" placement="region"
      action={<Button label="Clear filters" variant="secondary" onClick={() => { setCategory(undefined); onClear(); }} />}>
      No frameworks match
    </EmptyState>
  ) : (
    <EmptyState variant="first-use" placement="region">No available frameworks</EmptyState>
  );
  return (
    <Region title="Available" actions={search}>
      {design === "a" && (
        <InlineRow role="group" aria-label="Framework categories">
          {present.map((name) => (
            <ToggleButton key={name} label={name} isPressed={category === name}
              onPressedChange={(pressed) => setCategory(pressed ? name : undefined)} />
          ))}
        </InlineRow>
      )}
      {!shown.length ? empty : design === "a" ? grid(shown, "Available frameworks") : (
        <ContentStack role="group" aria-label="Available frameworks">
          {present.map((name) => {
            const list = shown.filter((entry) => primaryCategory(entry) === name);
            return list.length ? (
              <Region key={name} level={3} title={`${name} · ${list.length}`}>
                {grid(list, `${name} frameworks`)}
              </Region>
            ) : null;
          })}
        </ContentStack>
      )}
    </Region>
  );
}
