//! The HTML part of an email that carries the workspace's logo. Every email is written once, as
//! plain text; this turns that text into a page with the logo above it. The text is escaped
//! whole, so nothing a member typed (a title, a name) is ever read as markup, and the only
//! addresses made into links are the `http` and `https` ones the server wrote into the text. The
//! page loads nothing: the logo is a part of the same message, named by its content ID.

use open_compliance_core::workspace_logo::PrintLogo;

/// The content ID of the logo part.
pub(super) const LOGO_CONTENT_ID: &str = "workspace-logo";
/// The box the logo is shown in, in CSS pixels: half the printed picture's largest size.
const SHOWN_MAX_WIDTH: f32 = 200.0;
const SHOWN_MAX_HEIGHT: f32 = 48.0;

fn escape(text: &str, out: &mut String) {
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(character),
        }
    }
}

/// One line of the text: leading spaces kept, addresses made into links.
fn line(text: &str, out: &mut String) {
    let indent = text.len() - text.trim_start_matches(' ').len();
    out.push_str(&"&nbsp;".repeat(indent));
    for (index, word) in text[indent..].split(' ').enumerate() {
        if index > 0 {
            out.push(' ');
        }
        let address = word.trim_end_matches(['.', ',']);
        if address.starts_with("https://") || address.starts_with("http://") {
            out.push_str("<a href=\"");
            escape(address, out);
            out.push_str("\" style=\"color:#4338ca;text-decoration:none;word-break:break-all\">");
            escape(address, out);
            out.push_str("</a>");
            escape(&word[address.len()..], out);
        } else {
            escape(word, out);
        }
    }
}

/// The size the logo is shown at: inside the box, never larger than the picture itself.
fn shown_size(width: u32, height: u32) -> (u32, u32) {
    let (width, height) = (width.max(1) as f32, height.max(1) as f32);
    let scale = (SHOWN_MAX_WIDTH / width)
        .min(SHOWN_MAX_HEIGHT / height)
        .min(1.0);
    (
        (width * scale).round().max(1.0) as u32,
        (height * scale).round().max(1.0) as u32,
    )
}

/// The page for `body`, written in `language`, under a logo of `width` by `height` pixels described
/// by `name`.
pub(super) fn html(body: &str, language: &str, name: &str, width: u32, height: u32) -> String {
    let (shown_width, shown_height) = shown_size(width, height);
    let mut page = String::with_capacity(body.len() * 2 + 1024);
    page.push_str("<!doctype html>\n<html lang=\"");
    escape(language, &mut page);
    page.push_str(
        "\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         </head>\n<body style=\"margin:0;padding:0;background:#f5f6f8\">\n\
         <table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" \
         style=\"background:#f5f6f8\"><tr><td align=\"center\" style=\"padding:32px 16px\">\n\
         <table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" \
         style=\"max-width:560px;background:#ffffff;border:1px solid #e3e5ea;border-radius:12px\">\n\
         <tr><td style=\"padding:28px 32px 0\"><img src=\"cid:",
    );
    page.push_str(LOGO_CONTENT_ID);
    page.push_str("\" alt=\"");
    escape(name, &mut page);
    page.push_str(&format!(
        "\" width=\"{shown_width}\" height=\"{shown_height}\" \
         style=\"display:block;border:0;width:{shown_width}px;height:{shown_height}px\"></td></tr>\n\
         <tr><td style=\"padding:20px 32px 12px;font-family:Inter,-apple-system,'Segoe UI',\
         Helvetica,Arial,sans-serif;font-size:15px;line-height:1.55;color:#1b1d23\">\n"
    ));
    for paragraph in body
        .replace("\r\n", "\n")
        .split("\n\n")
        .map(|paragraph| paragraph.trim_matches('\n'))
        .filter(|paragraph| !paragraph.trim().is_empty())
    {
        page.push_str("<p style=\"margin:0 0 16px\">");
        for (index, text) in paragraph.split('\n').enumerate() {
            if index > 0 {
                page.push_str("<br>\n");
            }
            line(text, &mut page);
        }
        page.push_str("</p>\n");
    }
    page.push_str("</td></tr>\n</table>\n</td></tr></table>\n</body>\n</html>\n");
    page
}

/// The page for `body`, written in `language`, under `logo`.
pub(super) fn page(body: &str, language: &str, logo: &PrintLogo) -> String {
    html(
        body,
        language,
        logo.workspace_name().unwrap_or("Logo"),
        logo.width(),
        logo.height(),
    )
}
