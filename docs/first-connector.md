# Your first connector

**Evidence → Connectors** lists the tools you named in the setup under **Tools you use**, and the others under **Not connected**. This guide uses GitHub.

## Give GitHub access to one repository

Sign in as an administrator. Have a system in **Settings → Program scope** and permission to install a GitHub App on a repository with merged pull requests. For a walkthrough without credentials, inspect the three [example pull requests](approval-example.md) instead.

1. In **Evidence → Connectors**, open **GitHub** and choose **Create GitHub App**. Follow the [registration steps](connectors/github-app-setup.md#create-the-github-app-in-one-step). Save the private key when GitHub returns it. Keep it out of the checkout.
2. Install the App on just the selected repository and note its installation ID.
3. With the [server encryption secret](self-hosting.md) configured, choose **Connect** and supply the App ID, installation ID and key. If your deployment manages secrets on the host, use the [Compose instructions](connector-setup.md#first-github-check) instead.

## Verify the selection

Choose **Verify repositories**. Select the repository and map it to your system; the GitHub page then shows which repositories it reaches. If the repository is missing, check both the installation selection on GitHub and the [workspace selection](connectors/github-app-setup.md#select-repositories).

## Inspect a check

Choose **Run tests** on GitHub, then **View tests** on the repository row and **Open check**. Inspect the source and the result. A verified connection tells you the repository is reachable. It does not tell you whether someone approved a change.

Failed checks also appear on **Home** and, for their owner, in **My work**. For missing history, inspect [recorded coverage](connectors/github-app-setup.md#read-recorded-coverage) before drawing conclusions. Keep the check receipt for [your first audit](first-audit.md).
