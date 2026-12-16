//! The workspace's logo as the server itself prints it: at the top of an email and of a PDF it
//! lays out. The uploaded file (a PNG, JPEG or WebP image of at most 256 KiB, see
//! `workspace_brand` in `identity`) is decoded under fixed limits and scaled down to a small
//! picture, so what leaves the server is always pixels the server wrote: no metadata, no second
//! frame, no file a mail client or PDF reader has to trust. A logo that cannot be decoded within
//! the limits counts as no logo, and the email or PDF is then exactly what a workspace without a
//! logo gets.

use std::io::Cursor;

use image::{ImageFormat, ImageReader, Limits, imageops::FilterType};

/// The widest and tallest uploaded picture the server decodes, in pixels.
const SOURCE_MAX_SIDE: u32 = 4096;
/// The memory one decode may take: the largest accepted picture as RGBA, and as much again.
const DECODE_MAX_BYTES: u64 = 2 * 4 * (SOURCE_MAX_SIDE as u64) * (SOURCE_MAX_SIDE as u64);
/// The box the printed logo fits in, in pixels. It is shown at half this size or smaller.
const PRINT_MAX_WIDTH: u32 = 480;
const PRINT_MAX_HEIGHT: u32 = 144;

/// A workspace's logo, decoded and scaled down for print.
#[derive(Clone)]
pub struct PrintLogo {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
    workspace_name: Option<String>,
}

impl PrintLogo {
    /// The picture from an uploaded file of the type the server recognised at upload, or `None`
    /// when it cannot be decoded within the limits.
    pub fn from_upload(bytes: &[u8], media_type: &str) -> Option<Self> {
        let format = match media_type {
            "image/png" => ImageFormat::Png,
            "image/jpeg" => ImageFormat::Jpeg,
            "image/webp" => ImageFormat::WebP,
            _ => return None,
        };
        let mut limits = Limits::default();
        limits.max_image_width = Some(SOURCE_MAX_SIDE);
        limits.max_image_height = Some(SOURCE_MAX_SIDE);
        limits.max_alloc = Some(DECODE_MAX_BYTES);
        let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
        reader.limits(limits);
        let mut picture = reader.decode().ok()?;
        if picture.width() == 0 || picture.height() == 0 {
            return None;
        }
        if picture.width() > PRINT_MAX_WIDTH || picture.height() > PRINT_MAX_HEIGHT {
            picture = picture.resize(PRINT_MAX_WIDTH, PRINT_MAX_HEIGHT, FilterType::Triangle);
        }
        let picture = picture.into_rgba8();
        Some(Self {
            width: picture.width(),
            height: picture.height(),
            rgba: picture.into_raw(),
            workspace_name: None,
        })
    }

    pub const fn width(&self) -> u32 {
        self.width
    }

    pub const fn height(&self) -> u32 {
        self.height
    }

    /// The pixels, four bytes each (red, green, blue, opacity), row by row from the top.
    pub fn rgba(&self) -> &[u8] {
        &self.rgba
    }

    /// The workspace's name, for the picture's text alternative.
    pub fn workspace_name(&self) -> Option<&str> {
        self.workspace_name.as_deref()
    }

    /// The picture as a PNG file.
    pub fn png(&self) -> Option<Vec<u8>> {
        let mut file = Cursor::new(Vec::new());
        image::write_buffer_with_format(
            &mut file,
            &self.rgba,
            self.width,
            self.height,
            image::ExtendedColorType::Rgba8,
            ImageFormat::Png,
        )
        .ok()?;
        Some(file.into_inner())
    }
}

/// The logo of `workspace` for print, or `None` when it has none or it cannot be decoded. The
/// caller has already established that the reader may see this workspace.
pub async fn load(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<Option<PrintLogo>, sqlx::Error> {
    let row = sqlx::query_as::<_, (Vec<u8>, String, Option<String>)>(
        "SELECT logo, logo_media_type, display_name FROM workspaces
          WHERE id = $1 AND logo IS NOT NULL AND logo_media_type IS NOT NULL",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?;
    let Some((bytes, media_type, workspace_name)) = row else {
        return Ok(None);
    };
    let logo = tokio::task::spawn_blocking(move || PrintLogo::from_upload(&bytes, &media_type))
        .await
        .ok()
        .flatten();
    Ok(logo.map(|logo| PrintLogo {
        workspace_name: workspace_name.filter(|name| !name.trim().is_empty()),
        ..logo
    }))
}
