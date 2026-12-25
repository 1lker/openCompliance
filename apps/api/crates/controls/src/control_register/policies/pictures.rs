//! The pictures of a policy text. The text holds each as a Markdown image whose address is
//! `picture:<SHA-256>/<width>x<height>`: the digest of the stored file and the size it is shown at,
//! in CSS pixels. A stored picture never changes, so what covers the text (a revision's digest, its
//! approval, a signature) covers its pictures too. Any other image address stays text: a picture
//! outside the workspace is never loaded.
//!
//! An uploaded picture is untrusted. It is decoded under fixed limits and written again by the
//! server, so what is kept has no metadata, no second frame and nothing that was cropped away.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Cursor,
    sync::Arc,
};

use axum::{
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Response},
};
use base64::Engine;
use image::{
    DynamicImage, ImageFormat, ImageReader, Limits, Rgb, RgbImage, codecs::jpeg::JpegEncoder,
    imageops::FilterType,
};
use open_compliance_core::canonical_json::sha256_hex;
use serde::Serialize;
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{ApiError, AppError, AppState, ErrorCode, access, errors};

/// The most bytes one stored picture may have; the table `policy_pictures` holds the same bound.
const PICTURE_BYTES_MAX: usize = 512 * 1024;
/// The most bytes the pictures of one imported file may have together.
pub(super) const PICTURES_BYTES_MAX: usize = 4 * 1024 * 1024;
/// The most pictures read from one imported file.
pub(super) const PICTURES_MAX: usize = 20;
/// The widest and tallest picture the server decodes, in pixels.
const SOURCE_SIDE_MAX: u32 = 8192;
/// The memory one decode may take: a 24-megapixel photo as RGBA, and as much again.
const DECODE_BYTES_MAX: u64 = 2 * 4 * 24_000_000;
/// The widest and tallest stored picture, in pixels: sharp across the text of a printed page.
const STORED_SIDE_MAX: u32 = 1600;
/// Stored pixels for each CSS pixel a picture is shown at: sharp on a dense screen and in print.
const PIXELS_PER_CSS_PIXEL: u32 = 3;
/// The widest and tallest a picture may be shown, in CSS pixels.
const SHOWN_SIDE_MAX: u32 = 4000;
/// The quality a picture is written with as JPEG.
const JPEG_QUALITY: u8 = 85;
/// The characters of a SHA-256 digest in hexadecimal.
const DIGEST_CHARACTERS: usize = 64;
/// What an address of a stored picture starts with.
const SCHEME: &str = "picture:";
const PNG: &str = "image/png";
const JPEG: &str = "image/jpeg";

/// A picture as a text names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reference {
    pub(crate) digest: String,
    /// The width and height it is shown at, in CSS pixels.
    pub(crate) width: u32,
    pub(crate) height: u32,
}

impl Reference {
    /// The picture an image address names, or `None` for any other address.
    pub(crate) fn parse(address: &str) -> Option<Self> {
        let (digest, size) = address.strip_prefix(SCHEME)?.split_once('/')?;
        let (width, height) = size.split_once('x')?;
        let side = |text: &str| {
            text.parse::<u32>()
                .ok()
                .filter(|side| (1..=SHOWN_SIDE_MAX).contains(side))
        };
        is_digest(digest).then_some(())?;
        Some(Self {
            digest: digest.to_owned(),
            width: side(width)?,
            height: side(height)?,
        })
    }

    pub(super) fn address(&self) -> String {
        format!("{SCHEME}{}/{}x{}", self.digest, self.width, self.height)
    }
}

fn is_digest(text: &str) -> bool {
    text.len() == DIGEST_CHARACTERS
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// The digests of the pictures `text` names.
fn named(text: &str) -> BTreeSet<&str> {
    text.match_indices(SCHEME)
        .filter_map(|(at, scheme)| {
            let start = at + scheme.len();
            text.get(start..start + DIGEST_CHARACTERS)
        })
        .filter(|digest| is_digest(digest))
        .collect()
}

/// `text` with each of its pictures as its description in brackets, for a reader that takes text
/// only, such as an AI provider.
pub(crate) fn described(text: &str) -> String {
    let mut written = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("![") {
        let (before, image) = rest.split_at(start);
        written.push_str(before);
        let picture = image
            .split_once("](")
            .filter(|(description, _)| !description.contains('\n'))
            .and_then(|(description, after)| {
                let (address, after) = after.split_once(')')?;
                Reference::parse(address)?;
                Some((&description["![".len()..], after))
            });
        if let Some((description, after)) = picture {
            written.extend(["[", description, "]"]);
            rest = after;
        } else {
            written.push_str("![");
            rest = &image["![".len()..];
        }
    }
    written.push_str(rest);
    written
}

/// A stored picture: a PNG or JPEG file the server wrote.
#[derive(Clone, PartialEq, Eq)]
pub struct Picture {
    media_type: &'static str,
    bytes: Vec<u8>,
}

impl Picture {
    pub(crate) fn is_jpeg(&self) -> bool {
        self.media_type == JPEG
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn extension(&self) -> &'static str {
        if self.is_jpeg() { "jpg" } else { "png" }
    }

    pub(crate) fn decode(&self) -> Option<RgbImage> {
        let format = if self.is_jpeg() {
            ImageFormat::Jpeg
        } else {
            ImageFormat::Png
        };
        decode(&self.bytes, format).map(DynamicImage::into_rgb8)
    }
}

fn decode(bytes: &[u8], format: ImageFormat) -> Option<DynamicImage> {
    let mut limits = Limits::default();
    limits.max_image_width = Some(SOURCE_SIDE_MAX);
    limits.max_image_height = Some(SOURCE_SIDE_MAX);
    limits.max_alloc = Some(DECODE_BYTES_MAX);
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    reader.limits(limits);
    let picture = reader.decode().ok()?;
    (picture.width() > 0 && picture.height() > 0).then_some(picture)
}

/// How a file shows a picture it holds.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Shown {
    /// The shares cut off at the left, top, right and bottom.
    pub(super) crop: [f32; 4],
    pub(super) is_flipped_across: bool,
    pub(super) is_flipped_down: bool,
    /// Quarter turns clockwise.
    pub(super) turns: u8,
    /// The width and height in CSS pixels before it is turned, when the file states them.
    pub(super) size: Option<(u32, u32)>,
}

/// The picture in `file` as it is stored, and its name in a text; `None` when it is of a kind that
/// is not kept, too large, or cannot be read. The content decides the kind, never a file name.
pub(super) fn prepare(file: &[u8], shown: &Shown) -> Option<(Reference, Picture)> {
    let format = image::guess_format(file).ok().filter(|format| {
        matches!(
            format,
            ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::WebP
        )
    })?;
    let mut picture = decode(file, format)?;
    let (width, height) = (picture.width() as f32, picture.height() as f32);
    let [left, top, right, bottom] = shown.crop.map(|share| share.clamp(0.0, 1.0));
    let (kept_width, kept_height) = (1.0 - left - right, 1.0 - top - bottom);
    if kept_width <= 0.0 || kept_height <= 0.0 {
        return None;
    }
    // A crop is a copy, so one that cuts nothing off is not made.
    if [left, top, right, bottom].iter().any(|share| *share > 0.0) {
        // Rounded inwards, so that no pixel that was cut off is left.
        picture = picture.crop_imm(
            (width * left).ceil() as u32,
            (height * top).ceil() as u32,
            ((width * kept_width).floor() as u32).max(1),
            ((height * kept_height).floor() as u32).max(1),
        );
    }
    if shown.is_flipped_across {
        picture = picture.fliph();
    }
    if shown.is_flipped_down {
        picture = picture.flipv();
    }
    let (width, height) = shown
        .size
        .filter(|(width, height)| *width > 0 && *height > 0)
        .unwrap_or((picture.width(), picture.height()));
    let (width, height) = if shown.turns % 2 == 1 {
        (height, width)
    } else {
        (width, height)
    };
    picture = match shown.turns % 4 {
        1 => picture.rotate90(),
        2 => picture.rotate180(),
        3 => picture.rotate270(),
        _ => picture,
    };
    let side = |shown: u32| {
        shown
            .saturating_mul(PIXELS_PER_CSS_PIXEL)
            .clamp(1, STORED_SIDE_MAX)
    };
    if picture.width() > side(width) || picture.height() > side(height) {
        picture = picture.resize(side(width), side(height), FilterType::Lanczos3);
    }
    let picture = on_white(&picture);
    // The file may stretch a picture; its own proportions are kept.
    let height = (f64::from(width) * f64::from(picture.height()) / f64::from(picture.width()))
        .round() as u32;
    let stored = encode(&picture, format == ImageFormat::Jpeg)?;
    let reference = Reference {
        digest: sha256_hex(&stored.bytes),
        width: width.clamp(1, SHOWN_SIDE_MAX),
        height: height.clamp(1, SHOWN_SIDE_MAX),
    };
    Some((reference, stored))
}

/// `picture` on the white of the page it stood on, so a transparent drawing reads on any screen.
fn on_white(picture: &DynamicImage) -> RgbImage {
    let picture = picture.to_rgba8();
    RgbImage::from_fn(picture.width(), picture.height(), |x, y| {
        let [red, green, blue, alpha] = picture.get_pixel(x, y).0.map(u16::from);
        let over = |channel: u16| {
            u8::try_from((channel * alpha + 255 * (255 - alpha)) / 255).unwrap_or(u8::MAX)
        };
        Rgb([over(red), over(green), over(blue)])
    })
}

/// A photo as JPEG and anything else as PNG, or as JPEG when it would be too large as PNG.
fn encode(picture: &RgbImage, is_photo: bool) -> Option<Picture> {
    if !is_photo {
        let mut file = Cursor::new(Vec::new());
        picture.write_to(&mut file, ImageFormat::Png).ok()?;
        let bytes = file.into_inner();
        if bytes.len() <= PICTURE_BYTES_MAX {
            return Some(Picture {
                media_type: PNG,
                bytes,
            });
        }
    }
    let mut bytes = Vec::new();
    JpegEncoder::new_with_quality(&mut bytes, JPEG_QUALITY)
        .encode_image(picture)
        .ok()?;
    (bytes.len() <= PICTURE_BYTES_MAX).then_some(Picture {
        media_type: JPEG,
        bytes,
    })
}

/// Pictures by digest.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Pictures(BTreeMap<String, Arc<Picture>>);

impl Pictures {
    pub(super) fn insert(&mut self, digest: String, picture: Picture) {
        self.0.insert(digest, Arc::new(picture));
    }

    /// Lets go of the pictures `digests` does not name.
    pub(super) fn keep_only(&mut self, digests: &BTreeSet<String>) {
        self.0.retain(|digest, _| digests.contains(digest));
    }

    pub(super) fn size(&self) -> usize {
        self.0.values().map(|picture| picture.bytes.len()).sum()
    }

    pub(super) fn contains(&self, digest: &str) -> bool {
        self.0.contains_key(digest)
    }

    pub(crate) fn get(&self, digest: &str) -> Option<&Arc<Picture>> {
        self.0.get(digest)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &Picture)> {
        self.0
            .iter()
            .map(|(digest, picture)| (digest.as_str(), &**picture))
    }

    /// `text` with the address of every picture held here written as `address` says.
    pub fn readdressed(&self, text: &str, address: impl Fn(&str, &Picture) -> String) -> String {
        let mut written = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(at) = rest.find(SCHEME) {
            let end = rest[at..]
                .find([')', ' ', '\n'])
                .map_or(rest.len(), |length| at + length);
            written.push_str(&rest[..at]);
            let found = &rest[at..end];
            match Reference::parse(found)
                .and_then(|reference| Some((self.get(&reference.digest)?, reference)))
            {
                Some((picture, reference)) => {
                    written.push_str(&address(&reference.digest, picture));
                }
                None => written.push_str(found),
            }
            rest = &rest[end..];
        }
        written.push_str(rest);
        written
    }

    /// `text` with its pictures inside it, for a file that stands alone.
    pub(super) fn embedded_in(&self, text: &str) -> String {
        self.readdressed(text, |_, picture| {
            format!(
                "data:{};base64,{}",
                picture.media_type,
                base64::engine::general_purpose::STANDARD.encode(&picture.bytes)
            )
        })
    }

    /// The pictures as they are sent with a text to someone who reads only that text.
    pub fn sent(&self) -> Vec<PolicyPicture> {
        self.iter()
            .map(|(digest, picture)| PolicyPicture {
                digest: digest.to_owned(),
                media_type: picture.media_type.to_owned(),
                file_content: base64::engine::general_purpose::STANDARD.encode(&picture.bytes),
            })
            .collect()
    }
}

/// A picture of a policy text, sent with the text.
#[derive(Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyPicture {
    /// The SHA-256 the text names the picture by.
    digest: String,
    /// `image/png` or `image/jpeg`.
    media_type: String,
    /// The file, base64-encoded. An AI assistant is not given it.
    file_content: String,
}

/// The pictures of `workspace` that `texts` name. The caller has checked that the texts may be read.
pub async fn load<'t>(
    connection: &mut PgConnection,
    workspace: &str,
    texts: impl IntoIterator<Item = &'t str>,
) -> Result<Pictures, AppError> {
    let digests: Vec<&str> = texts
        .into_iter()
        .flat_map(named)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if digests.is_empty() {
        return Ok(Pictures::default());
    }
    let rows: Vec<(String, String, Vec<u8>)> = sqlx::query_as(
        "SELECT digest, media_type, bytes FROM policy_pictures
         WHERE workspace_id = $1 AND digest = ANY($2)",
    )
    .bind(workspace)
    .bind(digests)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut pictures = Pictures::default();
    for (digest, media_type, bytes) in rows {
        let media_type = if media_type == JPEG { JPEG } else { PNG };
        pictures.insert(digest, Picture { media_type, bytes });
    }
    Ok(pictures)
}

/// Keeps `pictures` for the texts of `workspace`. One that is kept already stays as it is.
pub(super) async fn save(
    connection: &mut PgConnection,
    workspace: &str,
    pictures: &Pictures,
) -> Result<(), AppError> {
    for (digest, picture) in pictures.iter() {
        sqlx::query(
            "INSERT INTO policy_pictures (workspace_id, digest, media_type, bytes)
             VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
        )
        .bind(workspace)
        .bind(digest)
        .bind(picture.media_type)
        .bind(&picture.bytes)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    }
    Ok(())
}

#[utoipa::path(
    get, path="/api/program/policy-pictures/{digest}", operation_id="readPolicyPicture",
    params(("digest"=String,Path,description="The SHA-256 a policy text names the picture by")),
    responses(
        (status=200,description="The picture",content_type="image/*",body=Vec<u8>),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Role may not read the policy library",body=ApiError),
        (status=404,description="No such picture in this workspace",body=ApiError),
        (status=500,description="The picture could not be read",body=ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(digest): Path<String>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    if !is_digest(&digest) {
        return Err(errors::not_found());
    }
    let picture: Option<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT media_type, bytes FROM policy_pictures WHERE workspace_id = $1 AND digest = $2",
    )
    .bind(&member.workspace_id)
    .bind(&digest)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let (media_type, bytes) = picture.ok_or_else(errors::not_found)?;
    let content_type = HeaderValue::from_str(&media_type)
        .map_err(|_| AppError::internal(ErrorCode::DocumentUnavailable))?;
    Ok((
        [
            (header::CONTENT_TYPE, content_type),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'; sandbox"),
            ),
        ],
        bytes,
    )
        .into_response())
}
