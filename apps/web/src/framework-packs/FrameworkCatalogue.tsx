import { Button } from "@astryxdesign/core/Button";
import { ToggleButton } from "@astryxdesign/core/ToggleButton";
import { NavigationRoot } from "../ui/layout/TextHelpers";
import { hasActiveTextSelection, INTERACTIVE_ROW_TARGET } from "../ui/layout/rowClick";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import type { ReactNode } from "react";
import { CatalogueCard, EmptyState, InlineFacts, InlineRow, Region, TileGrid } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { formatPackEdition, OriginLabel, PackStatus } from "./pack-display";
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
  activationMenu: (pack: PackSummary) => ReactNode;
  onPreview: (pack: PackSummary) => void;
};

export function FrameworkCatalogue({
  packs, search, category, onCategory, onClear, filtered, onPreview, activationMenu,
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
        <TileGrid maxColumns={2} aria-label="Available frameworks">
          {packs.map((pack) => (
            <NavigationRoot key={packKey(pack)} onClick={(event) => {
              if (!isPlainLinkClick(event) || hasActiveTextSelection() || !(event.target instanceof Element)
                || event.target.closest(INTERACTIVE_ROW_TARGET)) return;
              onPreview(pack);
            }}>
            <CatalogueCard
              mark={<Mark kind="framework" id={pack.framework}>{null}</Mark>}
              name={pack.name}
              meta={<InlineFacts items={[formatPackEdition(pack), <PackStatus key="status" pack={pack} />]} />}
              description={(
                <InlineFacts items={[
                  listing(pack)?.description ?? (pack.origin === "custom" ? "Workspace-defined requirements" : "Framework requirements"),
                  pack.mappedRequirementCount > 0
                    ? `${pack.mappedRequirementCount} of ${pack.requirementCount} have a control`
                    : `${pack.requirementCount} ${pack.requirementCount === 1 ? "requirement" : "requirements"}`,
                  (pack.origin === "custom" || pack.assignedIdentifiers) && <OriginLabel key="origin" pack={pack} />,
                ]} />
              )}
              action={(
                <InlineRow>
                  <Button label={`View ${pack.name}`} variant="secondary" onClick={() => onPreview(pack)}>View</Button>
                  {activationMenu(pack)}
                </InlineRow>
              )}
            />
            </NavigationRoot>
          ))}
        </TileGrid>
      ) : filtered ? (
        <EmptyState
          variant="no-results"
          placement="region"
          action={<Button label="Clear filters" variant="secondary" onClick={onClear} />}
        >
          No frameworks match
        </EmptyState>
      ) : (
        <EmptyState variant="first-use" placement="region">No available frameworks</EmptyState>
      )}
    </Region>
  );
}
