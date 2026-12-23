import { base64Of } from "../shared/base64";

/** A local, unsent MIME draft. Only the server's approved CSV goes into the attachment.
 * Keep all visitor text out of headers except for the single validated mailbox. */
export async function replyDraft(to: string, subject: string, message: string, csv: Blob): Promise<Blob> {
  if (!/^[a-z0-9._+-]+@[a-z0-9.-]+$/i.test(to)) throw new Error("Invalid mailbox");
  const encode = (text: string) => base64Of(new Blob([text]));
  const attachment = await base64Of(csv);
  return new Blob([[
    "X-Unsent: 1",
    `To: ${to}`,
    `Subject: =?UTF-8?B?${await encode(subject)}?=`,
    "MIME-Version: 1.0",
    'Content-Type: multipart/mixed; boundary="answers-part"',
    "",
    "--answers-part",
    "Content-Type: text/plain; charset=utf-8",
    "Content-Transfer-Encoding: base64",
    "",
    await encode(message),
    "--answers-part",
    'Content-Type: text/csv; charset=utf-8; name="answers.csv"',
    'Content-Disposition: attachment; filename="answers.csv"',
    "Content-Transfer-Encoding: base64",
    "",
    attachment.match(/.{1,76}/g)?.join("\r\n"),
    "--answers-part--",
    "",
  ].join("\r\n")], { type: "message/rfc822" });
}
