import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQuery } from "@tanstack/react-query";
import { useId, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { ContentStack, DividerRows, Facts, InlineFacts, TightStack, type FactItem } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import {
  catalogMark,
  certificationAccessLabels,
  countryName,
  isHttpsLink,
  parentName,
  sentenceFromToken,
} from "./catalog";
import { catalogQuery } from "./queries";
import type { CatalogCertification, CatalogLegalEntity, CatalogVendor } from "./transport";

/** The page a fact was read from, at the supporting line's own size, named for what it is the source of. */
function Source({ href, of }: { href: string; of: string }) {
  return <Link href={href} type="inherit" isExternalLink hasUnderline>Source<VisuallyHidden> of {of}</VisuallyHidden></Link>;
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  const id = useId();
  return (
    <ContentStack as="section" aria-labelledby={id}>
      <Heading level={3} id={id}>{title}</Heading>
      {children}
    </ContentStack>
  );
}

function LegalEntity({ entity }: { entity: CatalogLegalEntity }) {
  return (
    <TightStack>
      <Text>{entity.name}</Text>
      <InlineFacts
        items={[
          entity.country ? countryName(entity.country.trim().toUpperCase()) : "Country not stated",
          entity.role,
          entity.sourceUrl && isHttpsLink(entity.sourceUrl) ? <Source key="src" href={entity.sourceUrl} of={entity.name} /> : false,
        ]}
      />
    </TightStack>
  );
}

/** One certification as the vendor states it: when it was read, from which page, and never as a verified fact. */
function Certification({ certification }: { certification: CatalogCertification }) {
  const name = certification.type.charAt(0).toUpperCase() + certification.type.slice(1);
  const details = [certification.scope, certification.periodOrExpiry].filter(Boolean).join(", ");
  const access = certification.access ? certificationAccessLabels[certification.access] : undefined;
  return (
    <TightStack>
      <Text>{name}</Text>
      <InlineFacts
        items={[
          <Text key="date" as="span" type="supporting" color="secondary">Stated by the vendor on <DateText value={certification.dateRead} /></Text>,
          access,
          isHttpsLink(certification.sourceUrl)
            ? <Source key="src" href={certification.sourceUrl} of={details ? `${name}, ${details}` : name} />
            : false,
        ]}
      />
      {details && <Text color="secondary">{details}</Text>}
    </TightStack>
  );
}

/**
 * What the starter catalog holds on the vendor that the register does not keep: the company it belongs to, the data it
 * usually handles, every legal entity when it lists more than one, and what it states about its certifications. It sits
 * under the form, apart from it, and is not saved with the vendor.
 */
export function CatalogFacts({
  access,
  vendor,
  context = "form",
  showDivider = true,
  defaultOpen = false,
}: {
  access: WorkspaceAccess;
  vendor: CatalogVendor;
  /** `"form"` shows Add-vendor instructions; `"record"` shows read-only reference copy on saved vendor Details. */
  context?: "form" | "record";
  showDivider?: boolean;
  defaultOpen?: boolean;
}) {
  const catalog = useQuery({ ...catalogQuery(access), enabled: vendor.parent !== null });
  const parent = parentName(vendor.parent, catalog.data?.vendors ?? []);
  const mark = catalogMark(vendor);
  const headingId = useId();
  const [open, setOpen] = useState(defaultOpen);
  const heading = <Heading level={3} accessibilityLevel={2} id={headingId}>{vendor.name}</Heading>;
  const typicalDataText = vendor.typicalDataAccess.map(sentenceFromToken).join(", ");
  const factItems: FactItem[] = [
    ...(parent ? [{ label: "Part of", value: parent }] : []),
    ...(vendor.typicalDataAccess.length > 0
      ? [{
        label: "Usually handles",
        value: context === "form"
          ? `${typicalDataText}. A hint; it does not answer Data shared.`
          : typicalDataText,
      }]
      : []),
  ];
  const summaryParts = [
    vendor.legalEntities.length > 1 ? `${vendor.legalEntities.length} legal entities` : null,
    vendor.certifications.length > 0
      ? `${vendor.certifications.length} stated ${vendor.certifications.length === 1 ? "certification" : "certifications"}`
      : null,
  ].filter(Boolean).join(" · ");
  return (
    <>
      {showDivider && <Divider />}
      <Collapsible
        isOpen={open}
        onOpenChange={setOpen}
        trigger={(
          <InlineFacts
            tone="body"
            items={[
              <Text key="toggle" as="span" weight="medium">{open ? "Hide catalog details" : "View catalog details"}</Text>,
              summaryParts ? <Text key="summary" as="span" type="supporting" color="secondary">{summaryParts}</Text> : false,
            ]}
          />
        )}
      >
        <ContentStack as="section" aria-labelledby={headingId}>
          <TightStack>
            {mark ? <Mark kind={mark.kind} id={mark.id} size="lg">{heading}</Mark> : heading}
            <Text as="p" color="secondary">
              From the starter catalog, checked on <DateText value={vendor.lastChecked} />.
              {context === "form" ? " For reference; it is not saved with the vendor." : " For reference."}
            </Text>
          </TightStack>
          {factItems.length > 0 && <Facts placement="stack" items={factItems} />}
          {vendor.legalEntities.length > 1 && (
            <Section title="Legal entities">
              {context === "form" && (
                <Text color="secondary">Use Contracting entity above to choose the one you contract with.</Text>
              )}
              <DividerRows>
                {vendor.legalEntities.map((entity, index) => <LegalEntity key={index} entity={entity} />)}
              </DividerRows>
            </Section>
          )}
          <Section title="Certifications">
            {vendor.certifications.length > 0
              ? (
                <DividerRows>
                  {vendor.certifications.map((certification, index) => <Certification key={index} certification={certification} />)}
                </DividerRows>
              )
              : <Text color="secondary">None listed</Text>}
          </Section>
        </ContentStack>
      </Collapsible>
    </>
  );
}
