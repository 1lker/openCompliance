import { guide } from "../lib/article.mjs";
import { facts } from "../lib/facts.mjs";

export default guide({
  file: "kvkk.mjs",
  path: "/kvkk",
  title: "KVKK compliance guide: Türkiye's data protection law | Open Compliance",
  socialTitle: "KVKK compliance: Türkiye's personal data protection law, explained",
  description:
    "KVKK (Law No. 6698) explained: lawful processing, the duty to inform, data subject rights, 72-hour breach notification, VERBİS and the 2024 cross-border transfer rules.",
  eyebrow: "KVKK",
  h1: "KVKK compliance, explained plainly",
  lead: "KVKK is Türkiye's personal data protection law. It shares many ideas with GDPR but has its own registry, transfer rules and enforcement. Here is what a company processing personal data in Türkiye needs to do.",
  updated: "2026-12-14",
  facts: [
    ["Law", "Law No. 6698 on the Protection of Personal Data (Kişisel Verilerin Korunması Kanunu), 2016"],
    ["Regulator", "The Personal Data Protection Authority (KVKK) and its Board"],
    ["Registry", "VERBİS, for data controllers above the thresholds the Board sets"],
    ["Breach notification", "To the Board within 72 hours of becoming aware, by Board decision"],
    ["Request deadline", "30 days to answer a data subject (Article 13)"],
    ["2024 amendment", "Law No. 7499 changed special categories and cross-border transfers, from 1 June 2024"],
  ],
  sections: [
    {
      id: "processing",
      title: "Lawful processing",
      html: `<p>Personal data may be processed with explicit consent or under one of the conditions in Article 5, such as a legal requirement, performance of a contract, a legal obligation of the controller, or the controller's legitimate interest. Special categories, such as health and biometric data, follow stricter rules in Article 6, which the 2024 amendment rewrote to align more closely with GDPR.</p>
<p>The general principles in Article 4 will look familiar: lawfulness and fairness, accuracy, specific and legitimate purposes, relevance and limitation, and retention only as long as needed.</p>`,
    },
    {
      id: "inform-and-rights",
      title: "The duty to inform and data subject rights",
      html: `<p>Under Article 10, the controller must tell people who it is, why it processes their data, to whom it may be transferred, how it is collected and on what legal basis, and what their rights are. This is the <em>aydınlatma metni</em> (privacy notice).</p>
<p>Article 11 gives people the right to learn whether their data is processed, request information, ask for correction or deletion, learn about transfers, object to outcomes of automated analysis and claim compensation. Controllers must answer within 30 days, free of charge in most cases.</p>`,
    },
    {
      id: "security",
      title: "Data security and breaches",
      html: `<p>Article 12 requires all necessary technical and administrative measures to prevent unlawful processing and access and to keep data safe. If data is obtained unlawfully by others, the controller must notify the people concerned and the Board as soon as possible; the Board has set this at 72 hours, with a breach notification form and an internal breach response plan.</p>`,
    },
    {
      id: "verbis-and-transfers",
      title: "VERBİS and cross-border transfers",
      html: `<p>Controllers above the Board's thresholds, and those whose main activity is processing special category data, must register in VERBİS, the Data Controllers' Registry, with their processing inventory, retention periods and security measures.</p>
<p>Since 1 June 2024, transfers abroad follow a GDPR-like structure: an adequacy decision; or appropriate safeguards such as the Board's standard contracts (notified to the Authority within five business days of signing), binding corporate rules or approved undertakings; or, occasionally, one of the listed exceptions.</p>`,
    },
  ],
  helps: {
    title: "Manage KVKK with Open Compliance",
    intro: `<p>Open Compliance ships KVKK as a framework pack covering the law and its binding regulations, communiqués and Board decisions, in eight sections from lawful processing to VERBİS. It also ships Türkiye's Information and Communication Security Guide (BİG Rehberi).</p>`,
    points: [
      "Keep a processing inventory with purposes, legal bases, recipients and retention, ready for VERBİS.",
      "Track data subject applications against the 30-day deadline.",
      "Log breaches as incidents with the 72-hour notification decision on record.",
      "Reuse the same controls and records for GDPR.",
      "Self-host in Türkiye or wherever your data must stay.",
    ],
  },
  source: 'Law text: <a href="https://www.kvkk.gov.tr/">kvkk.gov.tr</a>. This guide is general information, not legal advice.',
  related: [
    ["/gdpr", "GDPR", "The EU regulation KVKK is modelled on."],
    ["/iso-27001", "ISO 27001", "Security measures behind Article 12."],
    ["/frameworks", "All frameworks", `${facts.frameworks} framework packs ready to activate.`],
  ],
});
