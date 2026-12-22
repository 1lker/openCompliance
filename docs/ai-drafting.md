# AI drafting

Open Compliance can draft policy text and security questionnaire answers with an AI model. It is off until a workspace administrator turns it on, and it has no built-in provider: you bring the endpoint, the model and the key. Use a hosted provider or a model you run yourself.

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
- **An address the server may call.** The server calls public addresses only and refuses private network addresses. A model on the same machine (a loopback address over plain HTTP) is accepted only by an installation that itself runs without HTTPS, such as a local one.

AI drafting is unavailable in the public demo, in the example workspace and in a read-only installation.

## Where it appears

Members who manage the program see the actions below once drafting is on. Other members never see them.

| Place | Action | What the model receives |
|---|---|---|
| **Policies**, new policy from a template | **Draft with AI** | The chosen template and up to 16 in-scope entries of the workspace's scope (entities, products, systems, locations, data) |
| A security questionnaire question | **Draft answer** | The question, and up to three matching in-force policies and three matching answer-library entries |
| The **Unanswered** tab of a security questionnaire | **Draft with AI** | The same, for each open question that no library answer or policy already covers |
| A check that reports insufficient evidence | **Draft a follow-up request** | That check's title, description, repository, rule, result, time and the sources it read, with each source's detail text |

Each draft lists its **Sources**: the records it was written from. If no record covers the question's topic, no draft is made and nothing is sent to the provider. An answer is written in the language of its question.

**Draft with AI** asks for one answer at a time and shows how far it is. Keep the page open until it finishes. **Stop** or leaving the page ends the run, and the drafts already made stay. A question whose draft fails is passed over and stays unanswered; after three failures in a row the run ends. A question you have open is left to you.

A policy draft keeps the template's headings, requirements and bracketed placeholders such as `[Organization Name]`; you fill those in afterwards as with any template.

## What leaves your installation

- Only the records listed above, and only when a member presses the action. Nothing is sent in the background.
- The request goes from your server straight to the base URL you configured. Open Compliance operates no AI service and receives none of it.
- Evidence documents, findings, the people register and draft or retired policies are never sent. A check follow-up sends that one check's summary and source list, not the files behind it; a source's detail text can name an account or a person the check observed.
- Prompts are not stored. A policy draft, or an answer drafted for one question, exists only in the member's browser until they use it. An answer drafted for a whole questionnaire is stored on its question with the records it was written from. A check follow-up draft is stored on its check with the model's name and the sources it cites.

Your provider's own terms decide what it keeps. Check them, or use a model you host.

## What is recorded

**Activity** records who viewed or saved the drafting settings, who tested the connection and who requested a policy draft or an answer, also when the request failed. A check follow-up is recorded when its draft is created, not when a request to the model fails. The entries hold no prompt, draft or key. The API never returns the key after it is saved.

## Check follow-ups and the server setting

A check follow-up uses the workspace's AI drafting settings. An installation that sets `OPEN_COMPLIANCE_DRAFT_MODEL_URL` and `OPEN_COMPLIANCE_DRAFT_MODEL` in the server's environment keeps using that model for check follow-ups in every workspace, and if those server settings are incomplete or unsafe, check follow-ups stay off in every workspace whatever a workspace has set up; see the [connector and check plan](connector-and-check-plan.md). Policy and questionnaire drafts always use the workspace's settings.
