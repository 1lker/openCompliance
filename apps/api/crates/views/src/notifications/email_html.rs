//! The HTML part of every email the server sends, laid out from an [`email_page::Page`].
//!
//! Mail programs differ more than browsers do, so the page is tables with inline styles, the button
//! is a table cell, and Outlook on Windows, which knows no `max-width`, gets fixed columns of its
//! own. The styles in the head only add a dark page and larger text on a phone: a program that drops
//! them still shows the light page. Every text is escaped whole, so nothing a member typed is ever
//! read as markup, and only `http` and `https` addresses become links. The page loads nothing: its
//! pictures are parts of the same message, named by their content IDs. Each drawing comes in ink for
//! a light and for a dark page (`scripts/render-email-images.mjs` draws them).

use std::collections::BTreeSet;

use open_compliance_core::{
    account_mail::{self, PRODUCT},
    email_page::{Drawing, Group, Link, Page, Row, RowIcon},
    workspace_logo::PrintLogo,
};

/// The content ID of the workspace's logo.
const LOGO: &str = "workspace-logo";
/// The box the logo is shown in, in CSS pixels: half the printed picture's largest size at most.
const LOGO_MAX_WIDTH: f32 = 200.0;
const LOGO_MAX_HEIGHT: f32 = 40.0;
/// The widths of the page's columns, in CSS pixels: the footer, and the text and card above it.
const PAGE_WIDTH: u32 = 530;
const TEXT_WIDTH: u32 = 450;
/// The sides of the square pictures, in CSS pixels.
const DRAWING_SIDE: u32 = 96;
const ICON_SIDE: u32 = 18;
const MARK_SIDE: u32 = 24;

const FONT: &str = "font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";
const INK: &str = "color:#141413";
const QUIET: &str = "color:#6b6a63";
const ALARM: &str = "color:#b3261e";

/// What the inline styles cannot say. `data-ogsc` is how Outlook on the web marks its dark page.
const HEAD_STYLES: &str = "\
:root{color-scheme:light dark;supported-color-schemes:light dark}\
a{text-decoration:none}\
@media (max-width:520px){\
.oc-text{font-size:17px!important;line-height:26px!important}\
.oc-small{font-size:14px!important;line-height:22px!important}\
.oc-gap{height:56px!important}\
}\
@media (prefers-color-scheme:dark){\
.oc-page{background:#1f1e1d!important}\
.oc-ink{color:#f1efe8!important}\
.oc-quiet{color:#a5a299!important}\
.oc-alarm{color:#f2988f!important}\
.oc-line{border-color:#45433f!important}\
.oc-button{background:#f1efe8!important}\
.oc-button a{color:#141413!important}\
.oc-light{display:none!important}\
.oc-dark{display:block!important;max-height:none!important}\
}\
[data-ogsc] .oc-ink{color:#f1efe8!important}\
[data-ogsc] .oc-quiet{color:#a5a299!important}\
[data-ogsc] .oc-alarm{color:#f2988f!important}\
[data-ogsc] .oc-light{display:none!important}\
[data-ogsc] .oc-dark{display:block!important;max-height:none!important}";

/// A page and the pictures it names, each a content ID with a PNG file.
pub(super) struct Rendered {
    pub(super) html: String,
    pub(super) pictures: Vec<(String, Vec<u8>)>,
}

macro_rules! pictures {
    ($name:expr, $($known:literal)+) => {
        match $name {
            $(concat!($known, "-light") => include_bytes!(concat!("email/png/", $known, "-light.png")),
              concat!($known, "-dark") => include_bytes!(concat!("email/png/", $known, "-dark.png")),)+
            _ => return None,
        }
    };
}

/// The PNG file of a drawing for one kind of page.
fn picture(name: &str) -> Option<&'static [u8]> {
    Some(pictures!(name,
        "mark" "envelope" "key" "folder" "alert" "clipboard"
        "icon-people" "icon-upload" "icon-document" "icon-branch" "icon-person" "icon-storage"
        "icon-chat" "icon-mention" "icon-check" "icon-calendar" "icon-vendor" "icon-connector"
        "icon-risk" "icon-audit" "icon-task"))
}

const fn drawing(drawing: Drawing) -> &'static str {
    match drawing {
        Drawing::Envelope => "envelope",
        Drawing::Key => "key",
        Drawing::Folder => "folder",
        Drawing::Alert => "alert",
        Drawing::Clipboard => "clipboard",
    }
}

const fn icon(icon: RowIcon) -> &'static str {
    match icon {
        RowIcon::People => "icon-people",
        RowIcon::Upload => "icon-upload",
        RowIcon::Document => "icon-document",
        RowIcon::Branch => "icon-branch",
        RowIcon::Person => "icon-person",
        RowIcon::Storage => "icon-storage",
        RowIcon::Chat => "icon-chat",
        RowIcon::Mention => "icon-mention",
        RowIcon::Check => "icon-check",
        RowIcon::Calendar => "icon-calendar",
        RowIcon::Vendor => "icon-vendor",
        RowIcon::Connector => "icon-connector",
        RowIcon::Risk => "icon-risk",
        RowIcon::Audit => "icon-audit",
        RowIcon::Task => "icon-task",
    }
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 16);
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
    out
}

/// `label` as a link to `url`, or as text when the address is not one a browser opens.
fn anchor(label: &str, url: &str, class: &str, style: &str) -> String {
    let label = escape(label);
    if url.starts_with("https://") || url.starts_with("http://") {
        format!(
            "<a href=\"{}\" class=\"{class}\" style=\"{style}\">{label}</a>",
            escape(url)
        )
    } else {
        format!("<span class=\"{class}\" style=\"{style}\">{label}</span>")
    }
}

/// `text` with its line breaks kept.
fn lines(text: &str) -> String {
    escape(&text.replace("\r\n", "\n")).replace('\n', "<br>")
}

/// The web address `word` starts with, without the punctuation after it. `None` when a letter outside
/// ASCII follows at once, or an apostrophe and more text follow a path: they may belong to the address or
/// to the sentence, and a link must not guess.
fn address(word: &str) -> Option<&str> {
    let end = word
        .find(|character: char| !character.is_ascii_graphic() || "\"'<>".contains(character))
        .unwrap_or(word.len());
    let mut address = &word[..end];
    let rest = &word[end..];
    // An apostrophe never stands in a host's name, so there it starts a suffix ("https://acme.com'da").
    let in_path = address.split_once("//")?.1.contains(['/', '?', '#']);
    let unclear = if in_path && rest.starts_with(['\'', '’']) {
        rest.contains(char::is_alphanumeric)
    } else {
        rest.starts_with(char::is_alphanumeric)
    };
    if unclear {
        return None;
    }
    while let Some(last) = address.chars().next_back() {
        let closes = last == ')' && address.matches('(').count() >= address.matches(')').count();
        if closes || !".,;:!?)]*".contains(last) {
            break;
        }
        address = &address[..address.len() - last.len_utf8()];
    }
    Some(address)
}

/// [`lines`] of a text a member wrote, with the web addresses in it as links.
fn linked(text: &str) -> String {
    let link = |word: &str| {
        let Some(address) = address(word) else {
            return escape(word);
        };
        anchor(
            address,
            address,
            "oc-ink",
            &format!("{INK};text-decoration:underline;word-break:break-all"),
        ) + &escape(&word[address.len()..])
    };
    let line = |line: &str| {
        line.split(' ')
            .map(|word| {
                if word.starts_with("https://") || word.starts_with("http://") {
                    link(word)
                } else {
                    escape(word)
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    };
    text.replace("\r\n", "\n")
        .split('\n')
        .map(line)
        .collect::<Vec<_>>()
        .join("<br>")
}

/// Whether white words stand out more than the page's dark ones on `ground`, close to WCAG 2's contrast.
fn is_dark(ground: [u8; 3]) -> bool {
    /// The brightness on which white and #141413 words stand out equally.
    const EVEN: f32 = 0.194;
    let [red, green, blue] = ground.map(|channel| (f32::from(channel) / 255.0).powf(2.2));
    0.2126 * red + 0.7152 * green + 0.0722 * blue < EVEN
}

/// The size the logo is shown at: inside the box, never larger than the picture itself.
fn logo_size(width: u32, height: u32) -> (u32, u32) {
    let (width, height) = (width.max(1) as f32, height.max(1) as f32);
    let scale = (LOGO_MAX_WIDTH / width)
        .min(LOGO_MAX_HEIGHT / height)
        .min(1.0);
    (
        (width * scale).round().max(1.0) as u32,
        (height * scale).round().max(1.0) as u32,
    )
}

struct Writer {
    html: String,
    pictures: BTreeSet<String>,
}

impl Writer {
    fn push(&mut self, text: &str) {
        self.html.push_str(text);
    }

    /// A drawing `side` pixels square, in its ink for a light page and, hidden until the page is dark, for that.
    fn picture(&mut self, name: &str, side: u32) {
        for theme in ["light", "dark"] {
            let id = format!("{name}-{theme}");
            let image = |hidden: &str| {
                format!(
                    "<img src=\"cid:{id}\" alt=\"\" width=\"{side}\" height=\"{side}\" class=\"oc-{theme}\" \
                     style=\"display:block;border:0;margin:0 auto;width:{side}px;height:{side}px{hidden}\">"
                )
            };
            let image = if theme == "light" {
                image("")
            } else {
                // Outlook on Windows would show both.
                format!(
                    "<!--[if !mso]><!-->{}<!--<![endif]-->",
                    image(";display:none;max-height:0;overflow:hidden")
                )
            };
            self.push(&image);
            self.pictures.insert(id);
        }
    }

    /// A centred column at most `width` pixels wide around what `inside` writes.
    fn column(&mut self, width: u32, inside: impl FnOnce(&mut Self)) {
        self.push(&format!(
            "<!--[if mso]><table role=\"presentation\" align=\"center\" width=\"{width}\" cellpadding=\"0\" \
             cellspacing=\"0\"><tr><td><![endif]-->\n\
             <table role=\"presentation\" align=\"center\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" \
             style=\"max-width:{width}px;margin:0 auto\">\n"
        ));
        inside(self);
        self.push("</table>\n<!--[if mso]></td></tr></table><![endif]-->\n");
    }

    /// Empty room. `class` lets the head's styles change it on a phone.
    fn gap(&mut self, height: u32, class: &str) {
        self.push(&format!(
            "<tr><td class=\"{class}\" height=\"{height}\" style=\"height:{height}px;font-size:0;line-height:0\">\
             &nbsp;</td></tr>\n"
        ));
    }

    /// One line of the page, with `html` already escaped.
    fn text(&mut self, class: &str, style: &str, html: &str) {
        self.push(&format!(
            "<tr><td class=\"{class}\" style=\"{FONT};{style}\">{html}</td></tr>\n"
        ));
    }

    fn brand(&mut self, logo: Option<&PrintLogo>) {
        self.push("<tr><td align=\"center\">");
        if let Some(logo) = logo {
            let (width, height) = logo_size(logo.width(), logo.height());
            let [red, green, blue] = logo.ground();
            let words = if is_dark(logo.ground()) {
                "#ffffff"
            } else {
                "#141413"
            };
            // A logo keeps the ground it was drawn for, so a dark one still shows on a dark page.
            self.push(&format!(
                "<table role=\"presentation\" align=\"center\" cellpadding=\"0\" cellspacing=\"0\"><tr>\
                 <td bgcolor=\"#{red:02x}{green:02x}{blue:02x}\" style=\"background:#{red:02x}{green:02x}{blue:02x};\
                 border-radius:8px;padding:8px 12px\"><img src=\"cid:{LOGO}\" alt=\"{alt}\" width=\"{width}\" \
                 height=\"{height}\" style=\"{FONT};color:{words};font-size:13px;display:block;border:0;width:{width}px;\
                 height:{height}px\"></td></tr></table>",
                alt = escape(logo.workspace_name().unwrap_or("Logo")),
            ));
        } else {
            self.push(
                "<table role=\"presentation\" align=\"center\" cellpadding=\"0\" cellspacing=\"0\"><tr><td>",
            );
            self.picture("mark", MARK_SIDE);
            self.push(&format!(
                "</td><td class=\"oc-ink\" style=\"{FONT};{INK};font-size:17px;line-height:24px;font-weight:600;\
                 letter-spacing:-0.3px;padding-left:8px\">{PRODUCT}</td></tr></table>"
            ));
        }
        self.push("</td></tr>\n");
    }

    fn button(&mut self, button: &Link) {
        self.push(
            "<tr><td align=\"center\"><table role=\"presentation\" align=\"center\" cellpadding=\"0\" \
             cellspacing=\"0\"><tr><td class=\"oc-button\" align=\"center\" bgcolor=\"#141413\" \
             style=\"background:#141413;border-radius:10px;mso-padding-alt:12px 24px\">",
        );
        self.push(&anchor(
            &button.label,
            &button.url,
            "",
            &format!(
                "{FONT};display:inline-block;padding:12px 24px;font-size:15px;line-height:20px;font-weight:600;\
                 color:#ffffff;text-decoration:none"
            ),
        ));
        self.push("</td></tr></table></td></tr>\n");
    }

    fn row(&mut self, row: &Row) {
        self.push(
            "<tr><td style=\"padding:8px 0\"><table role=\"presentation\" width=\"100%\" cellpadding=\"0\" \
             cellspacing=\"0\"><tr><td width=\"40\" valign=\"middle\" style=\"width:40px\">\
             <table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\"><tr><td class=\"oc-line\" width=\"38\" \
             height=\"38\" align=\"center\" valign=\"middle\" \
             style=\"width:38px;height:38px;border:1px solid #e3e1da;border-radius:9px\">",
        );
        self.picture(icon(row.icon), ICON_SIDE);
        self.push(&format!(
            "</td></tr></table></td><td valign=\"middle\" style=\"{FONT};padding-left:14px;word-break:break-word\">"
        ));
        let title = format!("{INK};font-size:15px;line-height:21px;text-decoration:none");
        self.push(&match &row.url {
            // The mark sets it apart from a row that leads nowhere; the space keeps it on the title's line.
            Some(url) => anchor(&format!("{}\u{a0}›", row.title), url, "oc-ink", &title),
            None => format!(
                "<span class=\"oc-ink\" style=\"{title}\">{}</span>",
                escape(&row.title)
            ),
        });
        if let Some(detail) = &row.detail {
            let (class, colour) = if row.alarm {
                ("oc-alarm", ALARM)
            } else {
                ("oc-quiet", QUIET)
            };
            self.push(&format!(
                "<br><span class=\"{class}\" style=\"{colour};font-size:13px;line-height:18px\">{}</span>",
                escape(detail)
            ));
        }
        if let Some(action) = &row.action {
            self.push("<br>");
            self.push(&anchor(
                &action.label,
                &action.url,
                "oc-ink",
                &format!(
                    "{INK};display:inline-block;padding-top:4px;font-size:14px;line-height:20px;font-weight:600;\
                     text-decoration:none"
                ),
            ));
        }
        self.push("</td></tr></table></td></tr>\n");
    }

    fn card(&mut self, groups: &[Group]) {
        self.push(
            "<tr><td class=\"oc-line\" style=\"border:1px solid #e3e1da;border-radius:12px;padding:14px 22px\">\
             <table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\">\n",
        );
        for (index, group) in groups.iter().enumerate() {
            if index > 0 {
                self.gap(12, "");
            }
            let quiet = format!("{QUIET};font-size:13px;line-height:20px;padding:4px 0");
            if let Some(title) = &group.title {
                self.text("oc-quiet", &quiet, &escape(title));
            }
            for row in &group.rows {
                self.row(row);
            }
            if let Some(more) = &group.more {
                self.text("oc-quiet", &quiet, &escape(more));
            }
        }
        self.push("</table></td></tr>\n");
    }

    fn footer(&mut self, page: &Page, language: &str) {
        self.push(
            "<tr><td class=\"oc-line\" height=\"24\" style=\"height:24px;border-top:1px solid #e3e1da;font-size:0;\
             line-height:0\">&nbsp;</td></tr>\n",
        );
        let small = format!("{QUIET};font-size:13px;line-height:20px");
        let choices: Vec<String> = page
            .choices
            .iter()
            .map(|link| {
                anchor(
                    &link.label,
                    &link.url,
                    "oc-quiet",
                    &format!("{QUIET};text-decoration:underline"),
                )
            })
            .collect();
        let why: Vec<String> = page
            .why
            .iter()
            .map(|why| lines(why))
            .chain((!choices.is_empty()).then(|| choices.join(" &middot; ")))
            .collect();
        if !why.is_empty() {
            self.text("oc-quiet oc-small", &small, &why.join("<br>"));
            self.gap(16, "");
        }
        let sent: Vec<String> = page
            .from
            .iter()
            .map(|from| escape(from))
            .chain([escape(&account_mail::words(language).page.sent_with)])
            .collect();
        self.text("oc-quiet oc-small", &small, &sent.join("<br>"));
    }
}

/// `page` in `language`, under the workspace's logo or the product's name.
pub(super) fn render(page: &Page, language: &str, logo: Option<&PrintLogo>) -> Rendered {
    let logo = logo.and_then(|logo| Some((logo, logo.png()?)));
    let mut out = Writer {
        html: String::with_capacity(16 * 1024),
        pictures: BTreeSet::new(),
    };
    out.push(&format!(
        "<!doctype html>\n<html lang=\"{}\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta name=\"color-scheme\" content=\"light dark\">\n\
         <meta name=\"supported-color-schemes\" content=\"light dark\">\n\
         <meta name=\"format-detection\" content=\"telephone=no,date=no,address=no,email=no\">\n\
         <title>{}</title>\n<style>{HEAD_STYLES}</style>\n</head>\n\
         <body class=\"oc-page\" style=\"margin:0;padding:0;background:#ffffff;-webkit-text-size-adjust:100%\">\n",
        escape(language),
        escape(&page.heading),
    ));
    // What an inbox shows after the subject.
    let preview = page
        .paragraphs
        .first()
        .or(page.when.as_ref())
        .unwrap_or(&page.heading);
    out.push(&format!(
        "<div style=\"display:none;max-height:0;overflow:hidden;mso-hide:all\">{}</div>\n",
        escape(preview)
    ));
    out.push(
        "<table role=\"presentation\" class=\"oc-page\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" \
         bgcolor=\"#ffffff\" style=\"background:#ffffff\"><tr><td style=\"padding:40px 24px 48px\">\n",
    );
    out.column(TEXT_WIDTH, |out| {
        out.brand(logo.as_ref().map(|(logo, _)| *logo));
        out.gap(64, "oc-gap");
        out.push("<tr><td align=\"center\">");
        out.picture(drawing(page.drawing), DRAWING_SIDE);
        out.push("</td></tr>\n");
        out.gap(44, "");
        out.push(&format!(
            "<tr><td align=\"center\"><h1 class=\"oc-ink\" style=\"{FONT};{INK};margin:0;font-size:25px;\
             line-height:32px;font-weight:700;letter-spacing:-0.5px;word-break:break-word\">{}</h1></td></tr>\n",
            escape(&page.heading)
        ));
        if let Some(when) = &page.when {
            out.text(
                "oc-quiet",
                &format!("{QUIET};padding-top:8px;text-align:center;font-size:14px;line-height:22px"),
                &escape(when),
            );
        }
        let align = if page.prose { "left" } else { "center" };
        for (index, paragraph) in page.paragraphs.iter().enumerate() {
            let room = if index == 0 { 8 } else { 12 };
            out.text(
                "oc-ink oc-text",
                &format!(
                    "{INK};padding-top:{room}px;text-align:{align};font-size:16px;line-height:24px;\
                     word-break:break-word"
                ),
                &if page.prose {
                    linked(paragraph)
                } else {
                    lines(paragraph)
                },
            );
        }
        if let Some(button) = &page.button {
            out.gap(24, "");
            out.button(button);
        }
        if let Some(note) = &page.note {
            out.text(
                "oc-quiet oc-small",
                &format!("{QUIET};padding-top:18px;text-align:center;font-size:13px;line-height:20px"),
                &escape(note),
            );
        }
        if !page.groups.is_empty() {
            out.gap(36, "");
            out.card(&page.groups);
        }
        out.gap(56, "");
    });
    out.column(PAGE_WIDTH, |out| out.footer(page, language));
    out.push("</td></tr></table>\n</body>\n</html>\n");

    let mut pictures: Vec<(String, Vec<u8>)> = out
        .pictures
        .into_iter()
        .filter_map(|id| Some((picture(&id)?.to_vec(), id)))
        .map(|(png, id)| (id, png))
        .collect();
    if let Some((_, png)) = logo {
        pictures.push((LOGO.to_owned(), png));
    }
    Rendered {
        html: out.html,
        pictures,
    }
}
