# Trust Center and questionnaires

## Publish the page

The Trust Center of a new workspace starts closed: its address answers as if the page did not exist. Prepare the page, then choose **Publish Trust Center** on the **Overview** tab. **Public Trust Center** under **Visibility** closes and opens it again at any time. A workspace that existed before this rule keeps the state it had, so an update closes no page.

## Choose what visitors can download

Configure the [Trust Center address](self-hosting.md#publish-the-trust-center-on-its-own-address). Review the exact document version in **Evidence** and remove confidential details before sharing. In **Trust Center**, choose **Publish document** and review the public title and summary.

- **Anyone** lets visitors download the file directly.
- **On request** lets you review access requests before granting a download.

A certificate or report that ends can have a **Valid until** day. Set it when you publish, or later with **Edit details**. Program managers are told 30 days before the proof of a framework shown as “Compliant” ends, and once after it, while the public page lists frameworks. If the list was off when the day passed, the second notice still goes out when the list returns within seven days. After that day (UTC) the page lists the framework by name only, also when the proof of only one of its parts ended. A framework “In progress” keeps its status and loses the link to that document. The document itself stays published until you withdraw it, and withdrawing it then no longer offers to keep “Compliant”. What you choose there applies to every part of the framework, such as all SOC 2 categories. In **Edit framework status**, taking such a document off asks for a valid one or another status; the list says which documents have passed their day. The parts of a framework can name different documents: the form then shows an ended one first, and each part keeps its own until you choose another for the framework. Set a later day to bring “Compliant” back, or remove the day if the document has no end. A newer version keeps the old day until you enter the new one.

You can ask visitors to accept confidentiality terms before they open such a document. The PDF record of that acceptance has to show the terms and the visitor's name, so the app refuses terms with [characters a PDF cannot show](policies.md#characters-a-pdf-cannot-show) and asks a visitor with such a name to write it in Latin letters.

Check the published entry from a signed-out browser. Verify the download behavior as well as the title. When the source changes, review the replacement version before publishing it.

## List published documents on another site

While the page is public, open **Trust Center → Overview → Visibility**. Choose **Copy embed code** and paste the snippet into the body of a page that can load scripts and fetch data from your installation. The list uses the host site’s styling. Review the installation origin before trusting its script on your site.

**View JSON** opens `GET /api/public/trust-center/{slug}/entries`. It returns an array of public titles and summaries for the published document versions, including documents available on request. It does not grant download access. No session or token is needed. Withdrawn documents disappear on the next read. A hidden page answers 404.

## Publish updates

On the **Updates** tab, choose **New update** to tell customers about a change to your security practices, privacy notice or subprocessors. Review it before you publish: an update cannot be edited afterwards. Visitors read updates on the public page and can subscribe by email. A subscription counts only after the visitor confirms it from the link they receive, and every email carries an unsubscribe link. Email subscriptions need outgoing email on the server; without it, updates still appear on the public page.

## State your security commitments

On the **Branding and domain** tab, choose **Add commitment** to state how you protect data in a short card, such as “Data is encrypted at rest”, with a one-line title and a description. Visitors read the cards before they open a document.

To leave the commitments, the questions and answers or the links off the public page without deleting them, turn off **Show security commitments**, **Show questions and answers** or **Show links** on the **Overview** tab. What you wrote is kept.

## Accept privacy requests

A workspace administrator can turn on **Privacy requests** so visitors can submit a data subject request from the public page. Each request starts its response deadline and appears under [Privacy](privacy.md#assign-and-track-a-request).

## Show your logo

Add the workspace logo in **Settings → Workspace**. It appears in the sidebar, on the public Trust Center, and in emails, PDF and Word exports.

To change the name and colours inside the workspace, choose **Edit branding** beside the logo in **Settings → Workspace**. Select a paired light and dark accent or use each member’s preference. Clear the product name to restore the usual name. The public Trust Center keeps its own appearance.

## Answer a customer questionnaire

In **Audits → Questionnaires**, choose **Suggest answers** to fill the open questions from your answer library and the policies in force. A question matches an earlier one that asks about the same topics in other words or another language. An answer that does not tell what was asked (how often, how long, how many or who) is not suggested. Open an answer to see the record it came from and the topics they share, and whether it is in another language than the question. Matching runs on your server and needs no AI. If a workspace administrator turned on [AI drafting](ai-drafting.md), **Draft with AI** writes the rest. A question that no topic covers stays open for you to answer.

Compare each question with the answer library. Check that the answer covers this product and the dates the customer asked about. Update outdated claims before marking an answer **Approved**. Add reusable answers to the library, leaving out customer-specific details.

Choose **Export CSV** and inspect the exported rows before sending them to the customer.
