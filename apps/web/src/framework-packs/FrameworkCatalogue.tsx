import { Button } from "@astryxdesign/core/Button";
import type { ReactNode } from "react";
import { ContentStack, EmptyState, InlineFacts, ListRow, Region, RowSection, Rows } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { formatPackEdition, OriginLabel } from "./pack-display";
import { packKey, type PackSummary } from "./transport";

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

export function matchesCatalogue(pack: PackSummary, needle: string) {
  return !needle || [pack.name, pack.edition, formatPackEdition(pack), listing(pack)?.description]
    .some((value) => value?.toLowerCase().includes(needle));
}

/**
 * The available frameworks in one section per category, in the categories' order, then the ones no category lists. A
 * framework in several categories is listed under each; a category with no framework has no section.
 */
function catalogueSections(packs: PackSummary[]) {
  return [...categories, OTHER]
    .map((name) => ({
      name,
      packs: packs.filter((pack) => {
        const entry = listing(pack);
        return entry ? entry.categories.some((category) => category === name) : name === OTHER;
      }),
    }))
    .filter((section) => section.packs.length > 0);
}

function CatalogueRow({ pack, isCurrent, onPreview }: { pack: PackSummary; isCurrent: boolean; onPreview: (pack: PackSummary) => void }) {
  return (
    <ListRow
      title={<Mark kind="framework" id={pack.framework} inline>{pack.name}</Mark>}
      meta={(
        <InlineFacts items={[
          formatPackEdition(pack),
          listing(pack)?.description ?? (pack.origin === "custom" ? "Workspace-defined requirements" : "Framework requirements"),
          pack.mappedRequirementCount > 0
            ? `${pack.mappedRequirementCount} of ${pack.requirementCount} have a control`
            : `${pack.requirementCount} ${pack.requirementCount === 1 ? "requirement" : "requirements"}`,
          (pack.origin === "custom" || pack.assignedIdentifiers) && <OriginLabel key="origin" pack={pack} />,
        ]} />
      )}
      activateLabel={`View ${pack.name}`}
      isCurrent={isCurrent}
      onActivate={() => onPreview(pack)}
    />
  );
}

type Props = {
  packs: PackSummary[];
  search: ReactNode;
  onClear: () => void;
  /** A search term is set: only the sections with a match are drawn, and each of them opens. */
  isSearching: boolean;
  /** No framework is active yet: the first section opens, so the list starts with frameworks to choose from. */
  opensFirst: boolean;
  /** The framework whose preview is open. */
  previewed?: PackSummary;
  onPreview: (pack: PackSummary) => void;
};

export function FrameworkCatalogue({ packs, search, onClear, isSearching, opensFirst, previewed, onPreview }: Props) {
  const sections = catalogueSections(packs);
  return (
    <Region title="Available" actions={search}>
      {sections.length ? (
        <ContentStack role="group" aria-label="Available frameworks">
          {sections.map((section, index) => (
            <RowSection
              // A search opens every section it draws, and clearing it folds them again.
              key={`${section.name}:${isSearching ? "search" : "browse"}`}
              label={section.name}
              count={section.packs.length}
              defaultIsOpen={isSearching || (opensFirst && index === 0)}
            >
              <Rows aria-label={`${section.name} frameworks`}>
                {section.packs.map((pack) => (
                  <CatalogueRow
                    key={packKey(pack)}
                    pack={pack}
                    isCurrent={previewed !== undefined && packKey(previewed) === packKey(pack)}
                    onPreview={onPreview}
                  />
                ))}
              </Rows>
            </RowSection>
          ))}
        </ContentStack>
      ) : isSearching ? (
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
