import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";

/**
 * Deterministic synthetic CISO Assistant `backup-full` archive fixture for IAN-14 tests and live UI shots.
 * Built solely from CISO Assistant's publicly documented Django `dumpdata` + `clica.py backup-full` layout:
 * - `backup.json.gz`
 * - `backup-manifest.jsonl`
 * - `attachments/evidence-revisions/{evidence_id}_v{version}_{filename}`
 */

export const CISO_FIXTURE_IDS = {
  folder: "10000000-0000-4000-8000-000000000001",
  users: {
    priya: "20000000-0000-4000-8000-000000000001",
    secondOwner: "20000000-0000-4000-8000-000000000002",
    departed: "20000000-0000-4000-8000-000000000003",
  },
  frameworks: {
    soc2: "30000000-0000-4000-8000-000000000001",
    iso27001: "30000000-0000-4000-8000-000000000002",
    unmappedNist: "30000000-0000-4000-8000-000000000003",
  },
  requirements: {
    soc2Cc61: "31000000-0000-4000-8000-000000000001",
    isoA51: "31000000-0000-4000-8000-000000000002",
    soc2SectionCc6: "31000000-0000-4000-8000-000000000003",
    soc2UnknownPi12: "31000000-0000-4000-8000-000000000004",
    nistUnmapped: "31000000-0000-4000-8000-000000000005",
  },
  controls: {
    accessReview: "40000000-0000-4000-8000-000000000001",
    deprecatedVpn: "40000000-0000-4000-8000-000000000002",
    dangling: "40000000-0000-4000-8000-999999999999",
  },
  evidences: {
    validInPeriod: "50000000-0000-4000-8000-000000000001",
    outsideBeforePeriod: "50000000-0000-4000-8000-000000000002",
    disallowedXlsx: "50000000-0000-4000-8000-000000000003",
    oversizedPdf: "50000000-0000-4000-8000-000000000004",
    emptyTxt: "50000000-0000-4000-8000-000000000005",
    missingAttachment: "50000000-0000-4000-8000-000000000006",
    outsideOnUntilBoundary: "50000000-0000-4000-8000-000000000007",
    dangling: "50000000-0000-4000-8000-999999999999",
  },
  evidenceRevisions: {
    validInPeriod: "51000000-0000-4000-8000-000000000001",
    outsideBeforePeriod: "51000000-0000-4000-8000-000000000002",
    disallowedXlsx: "51000000-0000-4000-8000-000000000003",
    oversizedPdf: "51000000-0000-4000-8000-000000000004",
    emptyTxt: "51000000-0000-4000-8000-000000000005",
    missingAttachment: "51000000-0000-4000-8000-000000000006",
    outsideOnUntilBoundary: "51000000-0000-4000-8000-000000000007",
  },
  policies: {
    validContainer: "60000000-0000-4000-8000-000000000001",
    validDocument: "61000000-0000-4000-8000-000000000001",
    validRevision: "62000000-0000-4000-8000-000000000001",
    oversizedContainer: "60000000-0000-4000-8000-000000000002",
    oversizedDocument: "61000000-0000-4000-8000-000000000002",
    oversizedRevision: "62000000-0000-4000-8000-000000000002",
    binaryContainer: "60000000-0000-4000-8000-000000000003",
    binaryDocument: "61000000-0000-4000-8000-000000000003",
    binaryRevision: "62000000-0000-4000-8000-000000000003",
  },
  assessments: {
    soc2Audit: "70000000-0000-4000-8000-000000000001",
    isoAudit: "70000000-0000-4000-8000-000000000002",
    raCc61: "71000000-0000-4000-8000-000000000001",
    raA51: "71000000-0000-4000-8000-000000000002",
    raSectionCc6: "71000000-0000-4000-8000-000000000003",
    raUnknownPi12: "71000000-0000-4000-8000-000000000004",
    raUnmappedNist: "71000000-0000-4000-8000-000000000005",
    raDanglingControl: "71000000-0000-4000-8000-000000000006",
  },
  tasks: {
    template: "80000000-0000-4000-8000-000000000001",
    completedNode: "81000000-0000-4000-8000-000000000001",
  },
  unsupportedRiskScenario: "90000000-0000-4000-8000-000000000001",
} as const;

export const CISO_FIXTURE_PERIOD = {
  periodFrom: "2026-07-01",
  periodUntil: "2026-10-01",
} as const;

export const CISO_FIXTURE_FILE_NAME = "northwind-ciso-assistant-backup-full.tar.gz";

const TAR_BLOCK_SIZE = 512;
const FIXED_MTIME = 1_786_752_000; // 2026-08-15T00:00:00Z
const MAX_OBJECT_BYTES = 8 * 1024 * 1024;

function sha256Hex(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function sha256Prefixed(bytes: Buffer): string {
  return `sha256:${sha256Hex(bytes)}`;
}

function writeOctal(buffer: Buffer, offset: number, length: number, value: number): void {
  const digits = value.toString(8).padStart(length - 1, "0");
  buffer.write(digits, offset, length - 1, "ascii");
  buffer[offset + length - 1] = 0;
}

function tarEntry(path: string, data: Buffer): Buffer {
  const pathBytes = Buffer.from(path, "utf8");
  if (pathBytes.length >= 100) {
    throw new Error(`ustar fixture path exceeds 99 bytes: ${path}`);
  }
  const header = Buffer.alloc(TAR_BLOCK_SIZE, 0);
  pathBytes.copy(header, 0);
  writeOctal(header, 100, 8, 0o644);
  writeOctal(header, 108, 8, 0);
  writeOctal(header, 116, 8, 0);
  writeOctal(header, 124, 12, data.length);
  writeOctal(header, 136, 12, FIXED_MTIME);
  header.fill(0x20, 148, 156);
  header[156] = 0x30; // '0' regular file
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");

  let checksum = 0;
  for (const byte of header) checksum += byte;
  const checksumText = checksum.toString(8).padStart(6, "0");
  header.write(checksumText, 148, 6, "ascii");
  header[154] = 0;
  header[155] = 0x20;

  const remainder = data.length % TAR_BLOCK_SIZE;
  const padding = remainder === 0 ? Buffer.alloc(0) : Buffer.alloc(TAR_BLOCK_SIZE - remainder, 0);
  return Buffer.concat([header, data, padding]);
}

function buildTarGz(entries: ReadonlyArray<{ path: string; data: Buffer }>): Buffer {
  const chunks = entries.map(({ path, data }) => tarEntry(path, data));
  chunks.push(Buffer.alloc(TAR_BLOCK_SIZE * 2, 0));
  const tarBuffer = Buffer.concat(chunks);
  const gz = gzipSync(tarBuffer, { level: 9 });
  // Pin gzip header mtime (bytes 4..7) and OS byte (byte 9) for cross-platform determinism.
  gz.writeUInt32LE(0, 4);
  gz[9] = 3; // Unix
  return gz;
}

function deterministicGzip(data: Buffer): Buffer {
  const gz = gzipSync(data, { level: 9 });
  gz.writeUInt32LE(0, 4);
  gz[9] = 3;
  return gz;
}

export type SyntheticCisoArchive = {
  fileName: string;
  bytes: Buffer;
  archiveDigest: string;
  validEvidencePdfDigest: string;
  outsideBeforeCsvDigest: string;
  outsideBoundaryTxtDigest: string;
};

/**
 * Builds the full synthetic CISO Assistant `backup-full` `.tar.gz` archive exercising every IAN-14 bucket:
 * - Preserved: applicable & deprecated controls with `external_code`, valid in-period PDF evidence, valid HTML policy
 *   converted to plain text <= 16,000 chars, valid control<->requirement (CC6.1, A.5.1) / evidence / policy links.
 * - Missing links: unmapped framework (NIST CSF 2.0), unmapped requirement code (PI1.2), section requirement (CC6),
 *   dangling evidence & control IDs, missing attachment file, unresolved owner email.
 * - Unsupported: `.xlsx` file, oversized (> 8 MiB) PDF file, 0-byte `.txt` file, > 16,000-char HTML policy,
 *   binary-only PDF/DOCX policy, extra control owner & unsupported control fields, unsupported Django model.
 * - Outside observation period (`[2026-07-01, 2026-10-01)`): evidence dated `2026-03-20` and `2026-10-01`.
 * - Provenance-only (no-inferred-pass): compliant RequirementAssessments and a completed TaskNode.
 */
const cachedSyntheticArchives = new Map<boolean, SyntheticCisoArchive>();

export function buildSyntheticCisoAssistantArchive(options?: {
  includeOversizedPdf?: boolean;
}): SyntheticCisoArchive {
  const includeOversizedPdf = options?.includeOversizedPdf ?? true;
  const cached = cachedSyntheticArchives.get(includeOversizedPdf);
  if (cached) return cached;
  const ids = CISO_FIXTURE_IDS;

  const validPdf = Buffer.from("%PDF-1.7\n% Northwind synthetic Q3 2026 access review sign-off\n", "utf8");
  const outsideBeforeCsv = Buffer.from("account,role,reviewed\npriya,operator,yes\n", "utf8");
  const outsideBoundaryTxt = Buffer.from("October boundary check log (excluded by half-open periodUntil).\n", "utf8");
  const disallowedXlsx = Buffer.from("PK\x03\x04synthetic-xlsx-workbook-payload", "binary");
  const oversizedPdf = Buffer.concat([
    Buffer.from("%PDF-1.7\n", "utf8"),
    Buffer.alloc(MAX_OBJECT_BYTES, 0x41), // total = 8,388,617 bytes (> MAX_OBJECT_BYTES)
  ]);
  const emptyTxt = Buffer.alloc(0);

  const longPolicyBody = `<p>${"Security governance requirement text for automated length check. ".repeat(260)}</p>`;

  const dumpObjects = [
    {
      model: "core.folder",
      pk: ids.folder,
      fields: { name: "Northwind Security Program" },
    },
    {
      model: "iam.user",
      pk: ids.users.priya,
      fields: { email: "priya@northwind.example" },
    },
    {
      model: "iam.user",
      pk: ids.users.secondOwner,
      fields: { email: "daniel@northwind.example" },
    },
    {
      model: "iam.user",
      pk: ids.users.departed,
      fields: { email: "departed@northwind.example" },
    },
    {
      model: "core.framework",
      pk: ids.frameworks.soc2,
      fields: {
        urn: "urn:intuitem:risk:framework:soc2-2017",
        ref_id: "SOC2-2017",
        name: "SOC 2 Security (2017)",
      },
    },
    {
      model: "core.framework",
      pk: ids.frameworks.iso27001,
      fields: {
        urn: "urn:intuitem:risk:framework:iso27001-2022",
        ref_id: "ISO-27001-2022",
        name: "ISO/IEC 27001:2022",
      },
    },
    {
      model: "core.framework",
      pk: ids.frameworks.unmappedNist,
      fields: {
        urn: "urn:intuitem:risk:framework:nist-csf-2.0",
        ref_id: "NIST-CSF-2.0",
        name: "NIST CSF 2.0",
      },
    },
    {
      model: "core.requirementnode",
      pk: ids.requirements.soc2Cc61,
      fields: {
        framework: ids.frameworks.soc2,
        urn: "urn:intuitem:risk:req_node:soc2-2017:cc6.1",
        ref_id: "CC6.1",
        name: "Logical access security",
        assessable: true,
      },
    },
    {
      model: "core.requirementnode",
      pk: ids.requirements.isoA51,
      fields: {
        framework: ids.frameworks.iso27001,
        urn: "urn:intuitem:risk:req_node:iso27001-2022:a.5.1",
        ref_id: "A.5.1",
        name: "Policies for information security",
        assessable: true,
      },
    },
    {
      model: "core.requirementnode",
      pk: ids.requirements.soc2SectionCc6,
      fields: {
        framework: ids.frameworks.soc2,
        urn: "urn:intuitem:risk:req_node:soc2-2017:cc6",
        ref_id: "CC6",
        name: "Logical and physical access controls",
        assessable: false,
      },
    },
    {
      model: "core.requirementnode",
      pk: ids.requirements.soc2UnknownPi12,
      fields: {
        framework: ids.frameworks.soc2,
        urn: "urn:intuitem:risk:req_node:soc2-2017:pi1.2",
        ref_id: "PI1.2",
        name: "Processing integrity inputs",
        assessable: true,
      },
    },
    {
      model: "core.requirementnode",
      pk: ids.requirements.nistUnmapped,
      fields: {
        framework: ids.frameworks.unmappedNist,
        urn: "urn:intuitem:risk:req_node:nist-csf-2.0:gv.oc-01",
        ref_id: "GV.OC-01",
        name: "Organizational context",
        assessable: true,
      },
    },
    {
      model: "core.appliedcontrol",
      pk: ids.controls.accessReview,
      fields: {
        ref_id: "AC-01",
        name: "Quarterly production access review",
        description: "Review privileged production accounts every quarter and remove stale access.",
        status: "active",
        category: "technical",
        folder: ids.folder,
        owner: [ids.users.priya, ids.users.secondOwner],
        evidences: [
          ids.evidences.validInPeriod,
          ids.evidences.outsideBeforePeriod,
          ids.evidences.outsideOnUntilBoundary,
          ids.evidences.disallowedXlsx,
          ...(includeOversizedPdf ? [ids.evidences.oversizedPdf] : []),
          ids.evidences.emptyTxt,
          ids.evidences.missingAttachment,
          ids.evidences.dangling,
        ],
        priority: 2,
        effort: "M",
        csf_function: "protect",
        filtering_labels: ["tier-1"],
      },
    },
    {
      model: "core.appliedcontrol",
      pk: ids.controls.deprecatedVpn,
      fields: {
        ref_id: "LEG-09",
        name: "Legacy VPN concentrator audit",
        description: "Retired after zero-trust migration completed.",
        status: "deprecated",
        category: "technical",
        folder: ids.folder,
        owner: [ids.users.departed],
        evidences: [],
      },
    },
    {
      model: "core.evidence",
      pk: ids.evidences.validInPeriod,
      fields: {
        name: "Q3 production access review sign-off",
        ref_id: "EV-2026-Q3",
        owner: [ids.users.priya],
        applied_controls: [ids.controls.accessReview],
        created_at: "2026-08-15T14:30:00Z",
      },
    },
    {
      model: "core.evidencerevision",
      pk: ids.evidenceRevisions.validInPeriod,
      fields: {
        evidence: ids.evidences.validInPeriod,
        version: 1,
        original_filename: "q3-access-review.pdf",
        attachment_hash: sha256Hex(validPdf),
        created_at: "2026-08-15T14:30:00Z",
      },
    },
    {
      model: "core.evidence",
      pk: ids.evidences.outsideBeforePeriod,
      fields: {
        name: "Q1 historical access review",
        ref_id: "EV-2026-Q1",
        owner: [ids.users.priya],
        applied_controls: [ids.controls.accessReview],
        created_at: "2026-03-20T09:00:00Z",
      },
    },
    {
      model: "core.evidencerevision",
      pk: ids.evidenceRevisions.outsideBeforePeriod,
      fields: {
        evidence: ids.evidences.outsideBeforePeriod,
        version: 1,
        original_filename: "q1-access-review.csv",
        attachment_hash: sha256Hex(outsideBeforeCsv),
        created_at: "2026-03-20T09:00:00Z",
      },
    },
    {
      model: "core.evidence",
      pk: ids.evidences.outsideOnUntilBoundary,
      fields: {
        name: "October boundary access export",
        ref_id: "EV-2026-Q4",
        owner: [ids.users.priya],
        applied_controls: [ids.controls.accessReview],
        created_at: "2026-10-01T00:00:00Z",
      },
    },
    {
      model: "core.evidencerevision",
      pk: ids.evidenceRevisions.outsideOnUntilBoundary,
      fields: {
        evidence: ids.evidences.outsideOnUntilBoundary,
        version: 1,
        original_filename: "oct-boundary.txt",
        attachment_hash: sha256Hex(outsideBoundaryTxt),
        created_at: "2026-10-01T00:00:00Z",
      },
    },
    {
      model: "core.evidence",
      pk: ids.evidences.disallowedXlsx,
      fields: {
        name: "Access matrix workbook",
        owner: [ids.users.priya],
        applied_controls: [ids.controls.accessReview],
        created_at: "2026-08-18T10:00:00Z",
      },
    },
    {
      model: "core.evidencerevision",
      pk: ids.evidenceRevisions.disallowedXlsx,
      fields: {
        evidence: ids.evidences.disallowedXlsx,
        version: 1,
        original_filename: "access-matrix.xlsx",
        attachment_hash: sha256Hex(disallowedXlsx),
        created_at: "2026-08-18T10:00:00Z",
      },
    },
    ...(includeOversizedPdf
      ? [
          {
            model: "core.evidence",
            pk: ids.evidences.oversizedPdf,
            fields: {
              name: "Raw audit log export",
              owner: [ids.users.priya],
              applied_controls: [ids.controls.accessReview],
              created_at: "2026-08-20T10:00:00Z",
            },
          },
          {
            model: "core.evidencerevision",
            pk: ids.evidenceRevisions.oversizedPdf,
            fields: {
              evidence: ids.evidences.oversizedPdf,
              version: 1,
              original_filename: "oversized-audit.pdf",
              attachment_hash: sha256Hex(oversizedPdf),
              created_at: "2026-08-20T10:00:00Z",
            },
          },
        ]
      : []),
    {
      model: "core.evidence",
      pk: ids.evidences.emptyTxt,
      fields: {
        name: "Empty placeholder export",
        owner: [ids.users.priya],
        applied_controls: [ids.controls.accessReview],
        created_at: "2026-08-21T10:00:00Z",
      },
    },
    {
      model: "core.evidencerevision",
      pk: ids.evidenceRevisions.emptyTxt,
      fields: {
        evidence: ids.evidences.emptyTxt,
        version: 1,
        original_filename: "empty-notes.txt",
        attachment_hash: sha256Hex(emptyTxt),
        created_at: "2026-08-21T10:00:00Z",
      },
    },
    {
      model: "core.evidence",
      pk: ids.evidences.missingAttachment,
      fields: {
        name: "Detached firewall screenshot",
        owner: [ids.users.priya],
        applied_controls: [ids.controls.accessReview],
        created_at: "2026-08-22T10:00:00Z",
      },
    },
    {
      model: "core.evidencerevision",
      pk: ids.evidenceRevisions.missingAttachment,
      fields: {
        evidence: ids.evidences.missingAttachment,
        version: 1,
        original_filename: "missing-firewall.png",
        created_at: "2026-08-22T10:00:00Z",
      },
    },
    {
      model: "doc_management.documentcontainer",
      pk: ids.policies.validContainer,
      fields: {
        name: "Access Control Policy",
        ref_id: "POL-AC-01",
        applied_controls: [ids.controls.accessReview],
      },
    },
    {
      model: "doc_management.manageddocument",
      pk: ids.policies.validDocument,
      fields: {
        container: ids.policies.validContainer,
        title: "Access Control Policy",
        owner: ids.users.priya,
        status: "published",
      },
    },
    {
      model: "doc_management.documentrevision",
      pk: ids.policies.validRevision,
      fields: {
        document: ids.policies.validDocument,
        version_number: 1,
        title: "Access Control Policy",
        content:
          "<h1>Access Control Policy</h1><p>Production systems require least-privilege access and quarterly review.</p>"
          + "<ul><li>Every account belongs to one named person.</li><li>Revoke access within one business day of role change.</li></ul>",
        status: "published",
        published_at: "2026-08-01T12:00:00Z",
      },
    },
    {
      model: "doc_management.documentcontainer",
      pk: ids.policies.oversizedContainer,
      fields: {
        name: "Enterprise Security Handbook",
        ref_id: "POL-HB-01",
        applied_controls: [ids.controls.accessReview],
      },
    },
    {
      model: "doc_management.manageddocument",
      pk: ids.policies.oversizedDocument,
      fields: {
        container: ids.policies.oversizedContainer,
        title: "Enterprise Security Handbook",
        owner: ids.users.priya,
        status: "published",
      },
    },
    {
      model: "doc_management.documentrevision",
      pk: ids.policies.oversizedRevision,
      fields: {
        document: ids.policies.oversizedDocument,
        version_number: 1,
        title: "Enterprise Security Handbook",
        content: longPolicyBody,
        status: "published",
        published_at: "2026-08-02T12:00:00Z",
      },
    },
    {
      model: "doc_management.documentcontainer",
      pk: ids.policies.binaryContainer,
      fields: {
        name: "Signed Acceptable Use PDF",
        ref_id: "POL-AUP-01",
        applied_controls: [ids.controls.accessReview],
      },
    },
    {
      model: "doc_management.manageddocument",
      pk: ids.policies.binaryDocument,
      fields: {
        container: ids.policies.binaryContainer,
        title: "Signed Acceptable Use PDF",
        owner: ids.users.priya,
        status: "published",
      },
    },
    {
      model: "doc_management.documentrevision",
      pk: ids.policies.binaryRevision,
      fields: {
        document: ids.policies.binaryDocument,
        version_number: 1,
        title: "Signed Acceptable Use PDF",
        content: "",
        pdf_snapshot: "policies/aup-signed.pdf",
        file: "policies/aup-signed.docx",
        status: "published",
        published_at: "2026-08-03T12:00:00Z",
      },
    },
    {
      model: "core.complianceassessment",
      pk: ids.assessments.soc2Audit,
      fields: {
        name: "2026 SOC 2 Readiness Audit",
        framework: ids.frameworks.soc2,
        status: "done",
      },
    },
    {
      model: "core.complianceassessment",
      pk: ids.assessments.isoAudit,
      fields: {
        name: "2026 ISO 27001 Readiness Audit",
        framework: ids.frameworks.iso27001,
        status: "done",
      },
    },
    {
      model: "core.requirementassessment",
      pk: ids.assessments.raCc61,
      fields: {
        compliance_assessment: ids.assessments.soc2Audit,
        requirement: ids.requirements.soc2Cc61,
        applied_controls: [ids.controls.accessReview],
        result: "compliant",
        status: "done",
        score: 100,
      },
    },
    {
      model: "core.requirementassessment",
      pk: ids.assessments.raA51,
      fields: {
        compliance_assessment: ids.assessments.isoAudit,
        requirement: ids.requirements.isoA51,
        applied_controls: [ids.controls.accessReview],
        result: "compliant",
        status: "done",
        score: 100,
      },
    },
    {
      model: "core.requirementassessment",
      pk: ids.assessments.raSectionCc6,
      fields: {
        compliance_assessment: ids.assessments.soc2Audit,
        requirement: ids.requirements.soc2SectionCc6,
        applied_controls: [ids.controls.accessReview],
        result: "compliant",
        status: "done",
      },
    },
    {
      model: "core.requirementassessment",
      pk: ids.assessments.raUnknownPi12,
      fields: {
        compliance_assessment: ids.assessments.soc2Audit,
        requirement: ids.requirements.soc2UnknownPi12,
        applied_controls: [ids.controls.accessReview],
        result: "compliant",
        status: "done",
      },
    },
    {
      model: "core.requirementassessment",
      pk: ids.assessments.raUnmappedNist,
      fields: {
        requirement: ids.requirements.nistUnmapped,
        applied_controls: [ids.controls.accessReview],
        result: "compliant",
        status: "done",
      },
    },
    {
      model: "core.requirementassessment",
      pk: ids.assessments.raDanglingControl,
      fields: {
        compliance_assessment: ids.assessments.soc2Audit,
        requirement: ids.requirements.soc2Cc61,
        applied_controls: [ids.controls.dangling],
        result: "partially_compliant",
        status: "in_progress",
      },
    },
    {
      model: "core.tasktemplate",
      pk: ids.tasks.template,
      fields: {
        name: "Monthly MFA verification task",
        applied_controls: [ids.controls.accessReview],
      },
    },
    {
      model: "core.tasknode",
      pk: ids.tasks.completedNode,
      fields: {
        task_template: ids.tasks.template,
        status: "completed",
        due_date: "2026-08-30",
        applied_controls: [ids.controls.accessReview],
        evidences: [ids.evidences.validInPeriod],
      },
    },
    {
      model: "core.riskscenario",
      pk: ids.unsupportedRiskScenario,
      fields: {
        name: "Cloud credential compromise",
        description: "Unsupported risk scenario entity in v1 migration.",
      },
    },
  ];

  const attachments: Array<{
    id: string;
    evidence_id: string;
    version: number;
    filename: string;
    created_at: string;
    data: Buffer;
  }> = [
    {
      id: ids.evidenceRevisions.validInPeriod,
      evidence_id: ids.evidences.validInPeriod,
      version: 1,
      filename: "q3-access-review.pdf",
      created_at: "2026-08-15T14:30:00Z",
      data: validPdf,
    },
    {
      id: ids.evidenceRevisions.outsideBeforePeriod,
      evidence_id: ids.evidences.outsideBeforePeriod,
      version: 1,
      filename: "q1-access-review.csv",
      created_at: "2026-03-20T09:00:00Z",
      data: outsideBeforeCsv,
    },
    {
      id: ids.evidenceRevisions.outsideOnUntilBoundary,
      evidence_id: ids.evidences.outsideOnUntilBoundary,
      version: 1,
      filename: "oct-boundary.txt",
      created_at: "2026-10-01T00:00:00Z",
      data: outsideBoundaryTxt,
    },
    {
      id: ids.evidenceRevisions.disallowedXlsx,
      evidence_id: ids.evidences.disallowedXlsx,
      version: 1,
      filename: "access-matrix.xlsx",
      created_at: "2026-08-18T10:00:00Z",
      data: disallowedXlsx,
    },
    ...(includeOversizedPdf
      ? [
          {
            id: ids.evidenceRevisions.oversizedPdf,
            evidence_id: ids.evidences.oversizedPdf,
            version: 1,
            filename: "oversized-audit.pdf",
            created_at: "2026-08-20T10:00:00Z",
            data: oversizedPdf,
          },
        ]
      : []),
    {
      id: ids.evidenceRevisions.emptyTxt,
      evidence_id: ids.evidences.emptyTxt,
      version: 1,
      filename: "empty-notes.txt",
      created_at: "2026-08-21T10:00:00Z",
      data: emptyTxt,
    },
  ];

  const manifestLines = attachments.map((item) =>
    JSON.stringify({
      id: item.id,
      evidence_id: item.evidence_id,
      version: item.version,
      filename: item.filename,
      size: item.data.length,
      attachment_hash: sha256Hex(item.data),
      created_at: item.created_at,
    }),
  );

  const entries: Array<{ path: string; data: Buffer }> = [
    {
      path: "backup.json.gz",
      data: deterministicGzip(Buffer.from(JSON.stringify(dumpObjects), "utf8")),
    },
    {
      path: "backup-manifest.jsonl",
      data: Buffer.from(`${manifestLines.join("\n")}\n`, "utf8"),
    },
    ...attachments.map((item) => ({
      path: `attachments/evidence-revisions/${item.evidence_id}_v${item.version}_${item.filename}`,
      data: item.data,
    })),
  ];

  const bytes = buildTarGz(entries);
  const archive: SyntheticCisoArchive = {
    fileName: CISO_FIXTURE_FILE_NAME,
    bytes,
    archiveDigest: sha256Prefixed(bytes),
    validEvidencePdfDigest: sha256Prefixed(validPdf),
    outsideBeforeCsvDigest: sha256Prefixed(outsideBeforeCsv),
    outsideBoundaryTxtDigest: sha256Prefixed(outsideBoundaryTxt),
  };
  cachedSyntheticArchives.set(includeOversizedPdf, archive);
  return archive;
}

export const LARGE_CISO_FIXTURE_FILE_NAME = "northwind-ciso-assistant-large-backup.tar.gz";

/** Deterministic incompressible bytes (xorshift32) so a synthetic PDF keeps > 8 MiB compressed size. */
function deterministicIncompressiblePdf(seed: number, payloadBytes: number): Buffer {
  const header = Buffer.from("%PDF-1.7\n% ", "utf8");
  const out = Buffer.allocUnsafe(header.length + payloadBytes);
  header.copy(out, 0);
  let state = seed >>> 0;
  let offset = header.length;
  const endAligned = header.length + (payloadBytes & ~3);
  while (offset < endAligned) {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    out.writeUInt32LE(state >>> 0, offset);
    offset += 4;
  }
  while (offset < out.length) {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    out[offset] = state & 0xff;
    offset += 1;
  }
  return out;
}

/**
 * Builds a valid CISO Assistant `backup-full` `.tar.gz` archive whose compressed byte length exceeds
 * 8 MiB (each individual PDF stays below the 8 MiB evidence-object cap, while the combined archive
 * exceeds the single-request limit and requires chunked upload per IAN-436).
 */
type LargeSyntheticCisoArchive = {
  fileName: string;
  bytes: Buffer;
  archiveDigest: string;
  part1Digest: string;
  part2Digest: string;
};

let cachedLargeSyntheticArchive: LargeSyntheticCisoArchive | undefined;

export function buildLargeSyntheticCisoAssistantArchive(): LargeSyntheticCisoArchive {
  if (cachedLargeSyntheticArchive) return cachedLargeSyntheticArchive;
  const ids = CISO_FIXTURE_IDS;
  const part1Pdf = deterministicIncompressiblePdf(0x51a7_2026, 4_600_000);
  const part2Pdf = deterministicIncompressiblePdf(0x88c3_2026, 4_600_000);
  const ev2Id = "50000000-0000-4000-8000-000000000099";
  const rev2Id = "51000000-0000-4000-8000-000000000099";

  const dumpObjects = [
    { model: "core.folder", pk: ids.folder, fields: { name: "Northwind Security Program" } },
    { model: "iam.user", pk: ids.users.priya, fields: { email: "priya@northwind.example" } },
    {
      model: "core.appliedcontrol",
      pk: ids.controls.accessReview,
      fields: {
        ref_id: "AC-01",
        name: "Quarterly production access review",
        description: "Review privileged production accounts every quarter and remove stale access.",
        status: "active",
        folder: ids.folder,
        owner: [ids.users.priya],
        evidences: [ids.evidences.validInPeriod, ev2Id],
      },
    },
    {
      model: "core.evidence",
      pk: ids.evidences.validInPeriod,
      fields: {
        name: "Q3 production access review sign-off (part 1)",
        owner: [ids.users.priya],
        applied_controls: [ids.controls.accessReview],
        created_at: "2026-08-15T14:30:00Z",
      },
    },
    {
      model: "core.evidencerevision",
      pk: ids.evidenceRevisions.validInPeriod,
      fields: {
        evidence: ids.evidences.validInPeriod,
        version: 1,
        original_filename: "q3-access-review-part1.pdf",
        attachment_hash: sha256Hex(part1Pdf),
        created_at: "2026-08-15T14:30:00Z",
      },
    },
    {
      model: "core.evidence",
      pk: ev2Id,
      fields: {
        name: "Q3 production access review sign-off (part 2)",
        owner: [ids.users.priya],
        applied_controls: [ids.controls.accessReview],
        created_at: "2026-08-16T14:30:00Z",
      },
    },
    {
      model: "core.evidencerevision",
      pk: rev2Id,
      fields: {
        evidence: ev2Id,
        version: 1,
        original_filename: "q3-access-review-part2.pdf",
        attachment_hash: sha256Hex(part2Pdf),
        created_at: "2026-08-16T14:30:00Z",
      },
    },
  ];

  const manifestLines = [
    JSON.stringify({
      id: ids.evidenceRevisions.validInPeriod,
      evidence_id: ids.evidences.validInPeriod,
      version: 1,
      filename: "q3-access-review-part1.pdf",
      size: part1Pdf.length,
      attachment_hash: sha256Hex(part1Pdf),
      created_at: "2026-08-15T14:30:00Z",
    }),
    JSON.stringify({
      id: rev2Id,
      evidence_id: ev2Id,
      version: 1,
      filename: "q3-access-review-part2.pdf",
      size: part2Pdf.length,
      attachment_hash: sha256Hex(part2Pdf),
      created_at: "2026-08-16T14:30:00Z",
    }),
  ];

  const chunks = [
    tarEntry("backup.json.gz", deterministicGzip(Buffer.from(JSON.stringify(dumpObjects), "utf8"))),
    tarEntry("backup-manifest.jsonl", Buffer.from(`${manifestLines.join("\n")}\n`, "utf8")),
    tarEntry(`attachments/evidence-revisions/${ids.evidences.validInPeriod}_v1_q3-access-review-part1.pdf`, part1Pdf),
    tarEntry(`attachments/evidence-revisions/${ev2Id}_v1_q3-access-review-part2.pdf`, part2Pdf),
    Buffer.alloc(TAR_BLOCK_SIZE * 2, 0),
  ];
  const bytes = gzipSync(Buffer.concat(chunks), { level: 1 });
  bytes.writeUInt32LE(0, 4);
  bytes[9] = 3;

  cachedLargeSyntheticArchive = {
    fileName: LARGE_CISO_FIXTURE_FILE_NAME,
    bytes,
    archiveDigest: sha256Prefixed(bytes),
    part1Digest: sha256Prefixed(part1Pdf),
    part2Digest: sha256Prefixed(part2Pdf),
  };
  return cachedLargeSyntheticArchive;
}
