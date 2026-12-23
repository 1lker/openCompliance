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

### Give the customer's own Excel or Word file back

Upload the Excel workbook (`.xlsx`) the customer sent. When you choose the file, each sheet shows the column the answers go into and, beside a dropdown, the column for comments. Both are found by their headers in every language the app offers, and you can change them. A column that already holds the customer's text, such as guidance under **Details**, is not picked for you. A column is picked only when it is surely the one: its header says nothing but **Answer** and whose answer it is, such as **Vendor response**. A longer header, such as **Response rating** or **Previous response**, is not picked, and of two columns that both fit neither is. Where two names stand over the columns, such as **Supplier** and **Bank**, only a column under the supplier's name is picked. Where a sheet has several questions side by side, only the answer column beside the question is picked. Where the headers repeat lower down with other columns, the answers follow the new headers. The questions of a sheet are read from one column: a table that has them in another column is not read, so compare the number of questions found with the file. When you choose the file, each sheet also says how many questions have no cell for their answer. Text in the answer column of a lower row may be the header of another table. The server compares that cell with the header and the answer cells of the table: if it looks like a header, or the formatting can't tell, nothing is filled in from that row down to the next header it recognizes. It does go on when the text is surely an answer cell's own, such as **Select an option** beside most questions. Rows that stand apart from the questions get no cell either: a title, a row without a number in a numbered list, a name among questions that are written out, everything below a title such as **For internal use only**, and a sheet that is answered throughout while another one is empty. The server can't tell every such row, for example a withdrawn question that kept its number, so check the cell named in the answer form before you approve. If you choose another question column, choose its answer column too. If a question has a dropdown in the file, choose one of its options before you approve the answer. The option goes into the dropdown and your text into the comment column.

**Download answered file** gives you the same workbook with the approved answers in their cells. Formatting, sheets, formulas, dropdowns and protection stay as the customer sent them. Only the height that Excel had worked out for an answered row is removed, so that Excel fits the row to the answer; a height the customer set stays. Excel also works the formulas out again when it opens the file. Answers are written as text, never as formulas. A cell whose answer is not approved keeps what the customer had in it. The answer form names the cell and the header nearest above it, and says when the cell is hidden. A question that has no cell in the file is marked **Only in the CSV** in the list, and the page counts such questions beside the file's name. Where a dropdown has no comment column, the file takes only the chosen option; an answer with more text is marked **Text only in the CSV** and counted too. If the answer cell already has text, the answer form shows that text before you approve; a comment never goes into a cell that has text. A question has no cell when its answer cell holds a formula, is merged with another question's, takes only a number or a date, has a dropdown whose options can't be read, stands below a row that may be a new header, or is locked in a protected sheet that leaves other answer or comment cells open. Its answer is only in the CSV.

A Word document (`.docx`) works the same way. Each table is read like a sheet and is named after the short line above it. Questions written as paragraphs that end in a question mark are read as well, and their answers go below them, into the empty paragraph or field if there is one. That happens only when the next question, a heading or the end of the document follows. Options, an instruction, a label such as **Answer:**, a table or a field in the question's own line may be where the customer wants the answer, so it is only in the CSV. Below a line or a table row such as **For internal use only** nothing is filled in; in a table, that is the rest of the table. A heading of the same or a higher level opens the document again. When the line is no heading itself, the headings that follow it belong to the closed part, and only a higher one opens the document again. Such a line before the first question may be about the whole document, so it counts only up to the next heading. Where a table's answer cell already has text, the form shows it before you approve. An answer cell can hold text, a text field or a dropdown. A cell with a tick box, a line to write on, a list, a picture or a tracked change takes no answer. Neither does one joined with another cell, one of two cells under one header, or a cell the customer locked. A question laid out as a card, with **Question** and **Answer** below each other, is read, but its answer is only in the CSV.

A file that could act on its own is not kept: one with macros, embedded objects, data connections, links to other files or programs, a digital signature, or functions that fetch or send data, such as `WEBSERVICE`. In a Word document these are also a template that is not on the author's own drive, a mail merge source, and fields that read other files. A file with a part the server does not know is not kept either. Links a person clicks may stay. A CSV file is not kept, and neither is any file when the installation has no evidence storage. Their questions are read and answered as usual, and the page says why the file can't be filled in. The file is stored with the workspace's evidence files and is deleted when you decline a visitor's questionnaire or erase the visitor's contact details.

For any questionnaire, **Export CSV** gives the questions and approved answers as rows. Open the file you send and check it first.
