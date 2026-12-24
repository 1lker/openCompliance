import { base64Of } from "../shared/base64";
import { PDF_TYPE } from "./transport";

/** A local, unsent MIME draft. Only the server's approved answers go into the attachment.
 * Keep all visitor text out of headers except for the single validated mailbox. */
export async function replyDraft(to: string, subject: string, message: string,
  attachments: { format: "csv" | "file"; answers: Blob }[]): Promise<Blob> {
  if (!/^[a-z0-9._+-]+@[a-z0-9.-]+$/i.test(to)) throw new Error("Invalid mailbox");
  const encode = (text: string) => base64Of(new Blob([text]));
  const attached = await Promise.all(attachments.map(async ({ format, answers }) => {
    // The attachment's own name: the customer's file name is visitor text.
    const [type, name] = format === "csv" ? ["text/csv; charset=utf-8", "answers.csv"]
      : answers.type.includes("wordprocessingml") ? ["application/vnd.openxmlformats-officedocument.wordprocessingml.document", "answers.docx"]
      : answers.type === PDF_TYPE ? [PDF_TYPE, "answers.pdf"]
      : ["application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "answers.xlsx"];
    return [
      "--answers-part",
      `Content-Type: ${type}; name="${name}"`,
      `Content-Disposition: attachment; filename="${name}"`,
      "Content-Transfer-Encoding: base64",
      "",
      (await base64Of(answers)).match(/.{1,76}/g)?.join("\r\n"),
    ];
  }));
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
    ...attached.flat(),
    "--answers-part--",
    "",
  ].join("\r\n")], { type: "message/rfc822" });
}
