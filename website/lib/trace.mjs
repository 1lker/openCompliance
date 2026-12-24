// The requirements one starter control supports, read from the starter control library, so the
// landing page's example stays the same as what a new installation maps.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const repository = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const { entries } = JSON.parse(readFileSync(join(repository, "apps/api/starter-controls/library.json"), "utf8"));

// The order the page lists them in, the short name it uses and the guide that explains the framework.
// SOC 2 keeps its categories in separate packs.
const shown = [
  [["aicpa-soc2-security", "aicpa-soc2-processing-integrity"], "SOC 2", "/soc-2"],
  [["iso-iec-27001"], "ISO/IEC 27001", "/iso-27001"],
  [["eu-gdpr"], "GDPR", "/gdpr"],
  [["eu-ai-act"], "EU AI Act", "/ai-compliance"],
  [["eu-nis2"], "NIS2", "/nis2"],
  [["eu-dora"], "DORA", "/dora"],
  [["pci-dss"], "PCI DSS"],
  [["nist-csf"], "NIST CSF 2.0", "/nist-csf"],
  [["nist-sp-800-53"], "NIST SP 800-53"],
  [["nist-sp-800-171"], "NIST SP 800-171"],
  [["cmmc"], "CMMC 2.0", "/cmmc"],
  [["iso-iec-42001"], "ISO/IEC 42001"],
  [["ftc-safeguards"], "FTC Safeguards"],
  [["uk-gdpr"], "UK GDPR"],
  [["tr-big-rehberi"], "BİG Rehberi"],
];

// "ART-32" reads "Art. 32"; DORA's "RTS-1774-ART-17" is Article 17 of Delegated Regulation 2024/1774.
function readable(id) {
  return id
    .replace(/^RTS-1774-ART-/, "RTS 2024/1774 Art. ")
    .replace(/^ART-/, "Art. ")
    .replace(/^CIR-/, "CIR ");
}

const control = entries.find((entry) => entry.id === "change-approval");
if (!control) throw new Error("The starter control library has no change-approval control");
const mapped = new Map(control.mappings.map(({ framework, requirements }) => [framework, requirements]));

export const tracedControl = control.title;
export const tracedRequirements = shown.map(([packs, name, page]) => {
  const requirements = packs.flatMap((pack) => mapped.get(pack) ?? []);
  if (!requirements.length) throw new Error(`${control.title} no longer maps to ${name}`);
  // A run of articles names their regulation once: "RTS 2024/1774 Art. 17, 37".
  const text = requirements.map(readable).join(", ").replace(/, RTS 2024\/1774 Art\. /g, ", ");
  return { name, page, requirements: text };
});
