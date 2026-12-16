import { guide } from "../lib/article.mjs";

export default guide({
  file: "cyber-essentials.mjs",
  path: "/cyber-essentials",
  title: "Cyber Essentials and Plus assessment guide | Open Compliance",
  socialTitle: "Cyber Essentials and Plus assessment guide",
  description:
    "Review the five UK Cyber Essentials controls, decide what belongs in scope and see what an assessor checks during a Cyber Essentials Plus audit.",
  eyebrow: "Cyber Essentials",
  h1: "How to prepare for Cyber Essentials and Plus",
  lead: "",
  updated: "2026-12-16",
  facts: [
    ["Scheme", "UK National Cyber Security Centre (NCSC)"],
    ["Cyber Essentials", "A certification body reviews your self-assessment"],
    ["Cyber Essentials Plus", "An assessor also tests the same five controls on your systems"],
    ["Renewal", "Every year"],
  ],
  sections: [
    {
      id: "scope",
      title: "Start with the services people use",
      html: `<p>Organisations of any size can use Cyber Essentials to reduce exposure to common internet threats. Start by deciding which part of the organisation the certificate will cover. Describe any boundary clearly enough for the certification body to check it.</p>
<p>Follow one employee through a normal working day. If they open company email on a personal phone and edit files in a cloud service, consider both the device and the service. Version 3.3 requires you to include cloud services used for organisational data within the boundary. Record which settings the provider manages and which you control.</p>`,
    },
    {
      id: "controls",
      title: "The five technical controls",
      html: `<table><thead><tr><th>Control</th><th>What to check</th></tr></thead><tbody>
<tr><td>Firewalls</td><td>Block unsolicited inbound connections unless someone has approved a business reason for access.</td></tr>
<tr><td>Secure configuration</td><td>Change default passwords and remove unused accounts and software.</td></tr>
<tr><td>Security updates</td><td>Use supported software and enable automatic updates where possible.</td></tr>
<tr><td>User access</td><td>Limit permissions to the job, separate administrator accounts and enable multi-factor authentication for cloud services where available.</td></tr>
<tr><td>Malware protection</td><td>Use appropriate protection such as anti-malware software or restricting which applications can run.</td></tr>
</tbody></table>`,
    },
    {
      id: "prepare",
      title: "Prepare evidence for Plus",
      html: `<ol>
<li>List devices by operating system and version. Compare the list with the machines reporting to your update service. Investigate any missing devices.</li>
<li>Keep firewall approvals, dated update reports and cloud sign-in settings behind your answers. Ask a director or equivalent to confirm the declaration.</li>
<li>Resolve discrepancies before the technical audit. The assessor selects a representative sample, so make devices running each operating system available for testing.</li>
</ol>`,
    },
  ],
  helps: {
    title: "Prepare with Open Compliance",
    intro: `<p>The UK Cyber Essentials pack contains 40 requirements covering v3.3 and Plus test cases.</p>`,
    points: [
      "Record who owns each control and the systems it covers.",
      "Attach update reports and track corrective work for devices that missed a fix.",
    ],
  },
  questions: [
    ["What is the difference between Cyber Essentials and Plus?", "<p>Both cover the same controls. Plus adds independent technical testing after the verified self-assessment.</p>"],
    ["Which updates have a 14-day deadline?", "<p>Under v3.3, apply fixes within 14 days of release if the vendor rates the vulnerability high risk or critical, its CVSS v3 base score is at least 7, or the vendor gives no severity details.</p>"],
    ["Can a cloud-only business apply?", "<p>Yes. Include the cloud services and check the devices and accounts people use to access them. Ask the provider for evidence of the controls it manages.</p>"],
  ],
  source: 'See the <a href="https://www.ncsc.gov.uk/cyberessentials/overview">NCSC overview</a>, <a href="https://iasme.co.uk/wp-content/uploads/sites/2/confluence/2570616848/cyber-essentials-requirements-for-it-infrastructure-v3-3-1.pdf">Requirements for IT Infrastructure v3.3 (PDF)</a> and <a href="https://ce-knowledge-hub.iasme.co.uk/space/CEKH/4412801084">IASME Plus guidance</a>. This guide is general information, not legal advice.',
  related: [
    ["/essential-eight", "Essential Eight", "Explore Australia’s eight mitigation strategies."],
    ["/iso-27001", "ISO 27001", "Organize security controls and reviews."],
  ],
});
