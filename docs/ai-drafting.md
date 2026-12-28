# AI drafting

Open Compliance can draft policy text and security questionnaire answers with an AI model. It is off until a workspace administrator turns it on, and it has no built-in provider: you bring the endpoint, the model and the key. Use a hosted provider or a model you run yourself. The same model can also [read new evidence](#read-new-evidence) before a person does; that is a separate switch, also off.

A draft is a suggestion. A policy draft, or an answer drafted for one question, is not saved until a person reads it and chooses **Use draft**, and the text can still be edited afterwards. Answers drafted for a whole questionnaire are saved as **Suggested** and wait under **To review**. They are never exported before a person approves them. A check follow-up draft is saved on the check as a pending draft, and nothing is sent to anyone until an operator approves it.

## Turn it on

You need the workspace administrator role, and a direct sign-in (not an embedded session).

1. Open **Settings**, then **Workspace**, and find **AI drafting**. Choose **Configure drafting**.
2. Choose your **Provider**: OpenAI, Anthropic, Google Gemini, Mistral or OpenRouter. For any other service or a model you host, choose **Other or self-hosted** and enter its **OpenAI-compatible base URL**, for example `https://model.example/v1`. A full address that ends in `/chat/completions` is accepted and saved without that path.
3. Enter the **Model name** exactly as the provider spells it.
4. Enter the **API key**. Leave it empty for a model that needs none.
5. Switch on **Enable AI drafting** and save.
6. Choose **Test connection**. The test sends a one-line request and waits at most 10 seconds.

The provider must offer the chat completions API (`POST <base URL>/chat/completions`). Most hosted providers and local model servers do.

To stop, switch it off in the same drawer. To delete the stored key, open the menu next to **Configure drafting** and choose **Remove saved key**.

### What the server needs

- **An encryption secret.** The key is sealed with the server's encryption secret before it is stored, so configure a [secret file or managed key service](server-encryption.md). Without it, saving a key answers "Configure server encryption before saving a key".
- **A patient proxy.** A full policy can take up to 180 seconds, and nothing is sent to the browser before the draft is complete. Let your reverse proxy wait at least 210 seconds; the bundled nginx template already does, and [the Helm guide](helm.md) shows the ingress annotation.
- **An address the server may call.** The server calls public addresses only and refuses private network addresses, except those the person who runs the server [names](#a-model-on-your-own-network). A model on the same machine (a loopback address over plain HTTP) is accepted only by an installation that itself runs without HTTPS, such as a local one.

### A model on your own network

Set `OPEN_COMPLIANCE_AI_PRIVATE_ENDPOINTS` in the server's environment to the exact addresses of your models, separated by commas, and restart the server:

```sh
OPEN_COMPLIANCE_AI_PRIVATE_ENDPOINTS=http://ollama:11434,https://models.corp.example
```

Each entry is a scheme, a host and a port, with no path. Nobody can add one from the app, and every other private address stays refused, so the setting does not let an administrator reach the rest of your network. Even a named host is refused when it resolves to a link-local or cloud metadata address, and a plain `http` address must be on your own network. If one entry cannot be read, the server logs an error and allows none.

AI drafting is unavailable in the public demo, in the example workspace and in a read-only installation.

## Where it appears

Members who manage the program see the actions below once drafting is on. Other members never see them.

| Place | Action | What the model receives |
|---|---|---|
| **Policies**, new policy from a template | **Draft with AI** | The chosen template and up to 16 in-scope entries of the workspace's scope (entities, products, systems, locations, data) |
| A security questionnaire question | **Draft answer** | The question, and up to three matching in-force policies and three matching answer-library entries, each with the day it was given or last edited but not whom it was given to |
| The **Unanswered** tab of a security questionnaire | **Draft with AI** | The same, for each open question that no library answer or policy already covers |
| A check that reports insufficient evidence | **Draft a follow-up request** | That check's title, description, repository, rule, result, time and the sources it read, with each source's detail text |

Each draft lists its **Sources**: the records it was written from. If no record covers the question's topic, no draft is made and nothing is sent to the provider. An answer is written in the language of its question.

**Draft with AI** asks for one answer at a time and shows how far it is. Keep the page open until it finishes. **Stop** or leaving the page ends the run, and the drafts already made stay. A question whose draft fails is passed over and stays unanswered; after three failures in a row the run ends. A question you have open is left to you.

A policy draft keeps the template's headings, requirements and bracketed placeholders such as `[Organization Name]`; you fill those in afterwards as with any template. The draft is written in the policy language you chose.

## Read new evidence

With **Read new evidence with AI** on, the model reads each file added as evidence, to a control or as the answer to an evidence request, and leaves an **AI note** for the reviewer. The switch is in the same drawer. It starts off, works whether drafting is on or off, and turns off when the address is changed, until you turn it on again for the new one.

The note stands beside the document, the evidence request and the review form. It says:

| Line | What it says |
|---|---|
| **Text** | Only when the text could not be read, or only in part |
| **Subject** | Whether the file seems to be about what was asked |
| **Date** | When the file says it was made; a missing or future date is pointed out |
| **Period** | The period the file covers and, for an evidence request, whether it includes the dates the evidence was given for |
| **Asked for** | Words of the request that nothing in the file seems to answer, three at most |
| **Words for AI models** | That the file holds text addressed to a model |

What needs a closer look comes first, then what the note can't tell. The review form folds the other lines, so that the decision stays in view. Each line names the page, row, slide or paragraph it relies on. The note can be wrong. It never accepts or refuses evidence, and no control, request or test reads it.

- **The file cannot steer the note.** The model's own sentences are never shown. The server keeps a quotation only if it finds the same words in the file, reads and compares the dates in those words itself, and names a missing part only in the words of the request. A date that can be read in two ways, such as 05/10/2026, is not told; one with dots, such as 05.10.2026, is read day first. A quarter is not told when the file speaks of a fiscal year. If the file, its title or its name holds instructions for a model, the note says so and says nothing else about the file. The server knows the usual English wording of such instructions and does not send a file that holds it; it relies on the model to report others. Invisible format characters, such as tag characters, are not sent. The model has no tools and reaches no other record. A file can still mislead a model with false content, as it can mislead a person.
- **Who sees it.** Only members who may open the document.
- **Uploads do not wait.** A file is read in the background, usually within a minute. The model has 120 seconds for one file, and a workspace's files are read one after another, so a model on a slow machine may not manage long files. It holds up no other workspace. If the model does not answer, the file is tried once more after ten minutes, and again when the settings are saved anew. The upload is unaffected.
- **Cost.** At most 100 readings by the model per workspace in 24 hours, and about 40,000 characters of each file. Files over the limit wait up to a week, oldest first. A file that is deleted no longer counts.
- **Which files.** Files given as evidence after the switch was turned on. An older document counts as new when it is linked to a control or submitted for a request. It reads PDF, Word, Excel, PowerPoint, CSV and text. A picture or a scan has no text to read, so nothing is sent and the note says so. Pictures, footnotes and comments inside a document are not read. Evidence that an import or an access review created is not read.
- **Another address.** When the address changes, files that waited for the old one are not sent to the new one.
- **A restored copy.** While an installation is paused, as every restored or drill copy is at first, neither files nor drafts are sent. Files given more than a week before an administrator confirms the copy as production get no note. See [workspace recovery](workspace-recovery.md).
- **Turning it off.** No further file is sent. A request that is already on its way to the model finishes, and notes that were written stay. Removing the saved key turns it off too.
- **Deletion.** When a file is deleted, its note is deleted with it.

## What leaves your installation

- For a draft, only the records listed above, and only when a member presses the action.
- With **Read new evidence with AI** on, for each new file: its text, title and file name, the title and objective of its control, the name and description of the evidence item, and the text of the evidence request. This happens in the background. Documents classified as **Restricted** are never sent.
- The request goes from your server straight to the base URL you configured. Open Compliance operates no AI service and receives none of it.
- With that switch off, evidence documents are never sent. Findings, the people register and draft or retired policies are never sent. A check follow-up sends that one check's summary and source list, not the files behind it; a source's detail text can name an account or a person the check observed.
- Characters nobody can see, such as zero-width and tag characters, are taken out of everything that is sent, and out of what the model writes back. What you review is the whole text.
- Prompts are not stored. A policy draft, or an answer drafted for one question, exists only in the member's browser until they use it. An answer drafted for a whole questionnaire is stored on its question with the records it was written from. A check follow-up draft is stored on its check with the model's name and the sources it cites.

Your provider's own terms decide what it keeps. Check them, or use a model you host.

## What is recorded

**Activity** records who viewed or saved the drafting settings, who turned **Read new evidence with AI** on or off (a new address is recorded as turned on again), who tested the connection and who requested a policy draft or an answer, also when the request failed. What a paused installation refuses is not recorded. A check follow-up is recorded when its draft is created, not when a request to the model fails. The entries hold no prompt, draft or key. The API never returns the key after it is saved.

## Check follow-ups and the server setting

A check follow-up uses the workspace's AI drafting settings. An installation that sets `OPEN_COMPLIANCE_DRAFT_MODEL_URL` and `OPEN_COMPLIANCE_DRAFT_MODEL` in the server's environment keeps using that model for check follow-ups in every workspace, and if those server settings are incomplete or unsafe, check follow-ups stay off in every workspace whatever a workspace has set up; see the [connector and check plan](connector-and-check-plan.md). Policy and questionnaire drafts always use the workspace's settings.
