import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Text } from "@astryxdesign/core/Text";
import { ToggleButton } from "@astryxdesign/core/ToggleButton";
import type { ReactNode } from "react";
import { InlineFacts, InlineRow, NavigationRoot, Region, Tile, TileGrid } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { formatPackEdition, OriginLabel } from "./pack-display";
import { packKey, type PackSummary } from "./transport";

const categories = ["Security", "Privacy", "AI", "Sector", "Regional"] as const;
type Category = typeof categories[number];

export function parseCategory(value: string | null) {
  return categories.find((name) => name.toLowerCase() === value);
}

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

export function matchesCatalogue(pack: PackSummary, category: Category | undefined, needle: string) {
  const entry = listing(pack);
  if (category && !entry?.categories.includes(category)) return false;
  return !needle || [pack.name, pack.edition, formatPackEdition(pack), entry?.description]
    .some((value) => value?.toLowerCase().includes(needle));
}

type Props = {
  packs: PackSummary[];
  search: ReactNode;
  category?: Category;
  onCategory: (category?: Category) => void;
  onClear: () => void;
  filtered: boolean;
  previewHref: (pack: PackSummary) => string;
  onPreview: (pack: PackSummary) => void;
  onActivate: (pack: PackSummary) => void;
  busy: boolean;
};

export function FrameworkCatalogue({
  packs, search, category, onCategory, onClear, filtered, previewHref, onPreview, onActivate, busy,
}: Props) {
  return (
    <Region title="Available" actions={search}>
      <InlineRow role="group" aria-label="Framework categories">
        {categories.map((name) => (
          <ToggleButton key={name} label={name} isPressed={category === name}
            onPressedChange={(pressed) => onCategory(pressed ? name : undefined)} />
        ))}
      </InlineRow>
      {packs.length ? (
        <TileGrid maxColumns={3} aria-label="Available frameworks">
          {packs.map((pack) => (
            <NavigationRoot key={packKey(pack)} onClick={(event) => {
              // Keep the list mounted for the peek. The card's separate Activate button handles its own click.
              if (!isPlainLinkClick(event) || !(event.target instanceof Element) || !event.target.closest("a")) return;
              event.preventDefault();
              onPreview(pack);
            }}>
              <Tile href={previewHref(pack)} linkLabel={pack.name}>
                <Mark kind="framework" id={pack.framework}><Text weight="medium">{pack.name}</Text></Mark>
                <Text color="secondary">{listing(pack)?.description ?? (pack.origin === "custom" ? "Workspace-defined requirements" : "Framework requirements")}</Text>
                <InlineFacts items={[
                  formatPackEdition(pack),
                  pack.mappedRequirementCount > 0
                    ? `${pack.mappedRequirementCount} of ${pack.requirementCount} have a control`
                    : `${pack.requirementCount} ${pack.requirementCount === 1 ? "requirement" : "requirements"}`,
                  (pack.origin === "custom" || pack.assignedIdentifiers) && <OriginLabel key="origin" pack={pack} />,
                ]} />
                <InlineRow>
                  <Button label={`Activate ${pack.name}`} variant="secondary"
                    isDisabled={busy} onClick={() => onActivate(pack)}>Activate</Button>
                </InlineRow>
              </Tile>
            </NavigationRoot>
          ))}
        </TileGrid>
      ) : filtered ? (
        <EmptyState title="No frameworks match" headingLevel={3} isCompact
          description="Change or clear the search and filters to see more frameworks."
          actions={<Button label="Clear filters" variant="secondary" onClick={onClear} />} />
      ) : (
        <Text color="secondary">No available frameworks</Text>
      )}
    </Region>
  );
}
