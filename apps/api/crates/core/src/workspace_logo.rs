//! The workspace's logo as the server itself prints it: at the top of an email and of a PDF it
//! lays out. The uploaded file (a PNG, JPEG or WebP image of at most 256 KiB, see
//! `workspace_brand` in `identity`) is decoded under fixed limits and scaled down to a small
//! picture, so what leaves the server is always pixels the server wrote: no metadata, no second
//! frame, no file a mail client or PDF reader has to trust. A logo that cannot be decoded within
//! the limits counts as no logo, and the email or PDF is then exactly what a workspace without a
//! logo gets.

use std::{collections::VecDeque, io::Cursor, sync::Arc};

use chrono::{DateTime, Utc};
use image::{ImageFormat, ImageReader, Limits, imageops::FilterType};

/// The widest and tallest uploaded picture the server decodes, in pixels.
const SOURCE_MAX_SIDE: u32 = 4096;
/// The memory one decode may take: the largest accepted picture as RGBA, and as much again.
const DECODE_MAX_BYTES: u64 = 2 * 4 * (SOURCE_MAX_SIDE as u64) * (SOURCE_MAX_SIDE as u64);
/// The box the printed logo fits in, in pixels. It is shown at half this size or smaller.
const PRINT_MAX_WIDTH: u32 = 480;
const PRINT_MAX_HEIGHT: u32 = 144;
/// The side of the square browser tab icon made from the logo, in pixels: twice the 32 px a
/// high-density tab shows.
const TAB_ICON_SIDE: u32 = 64;
/// The tab icons kept in memory, one per workspace: a few kilobytes each.
const TAB_ICONS_KEPT: usize = 64;

/// A finished tab icon; `None` for a logo that cannot be decoded.
type TabIcon = Option<Arc<[u8]>>;

/// The finished tab icons by workspace and the time its logo was uploaded, newest last. Anyone can
/// ask for a public icon, so each logo is decoded once, and the lock lets one decode run at a time.
static TAB_ICONS: tokio::sync::Mutex<VecDeque<(String, DateTime<Utc>, TabIcon)>> =
    tokio::sync::Mutex::const_new(VecDeque::new());

/// A workspace's logo, decoded and scaled down for print.
#[derive(Clone)]
pub struct PrintLogo {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
    workspace_name: Option<String>,
}

/// The uploaded file decoded under the fixed limits, or `None` when it cannot be.
fn decode_upload(bytes: &[u8], media_type: &str) -> Option<image::DynamicImage> {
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
    let picture = reader.decode().ok()?;
    (picture.width() > 0 && picture.height() > 0).then_some(picture)
}

/// The browser tab icon made from an uploaded logo: a square PNG with the whole logo centred in
/// it and nothing around it, so a wide logo is not stretched. `None` when the file cannot be
/// decoded within the limits. It decodes on the calling thread: call it from a blocking task.
fn tab_icon_png(bytes: &[u8], media_type: &str) -> Option<Vec<u8>> {
    let logo = decode_upload(bytes, media_type)?
        .resize(TAB_ICON_SIDE, TAB_ICON_SIDE, FilterType::Lanczos3)
        .into_rgba8();
    let mut icon = image::RgbaImage::new(TAB_ICON_SIDE, TAB_ICON_SIDE);
    image::imageops::overlay(
        &mut icon,
        &logo,
        i64::from((TAB_ICON_SIDE - logo.width()) / 2),
        i64::from((TAB_ICON_SIDE - logo.height()) / 2),
    );
    let mut file = Cursor::new(Vec::new());
    icon.write_to(&mut file, ImageFormat::Png).ok()?;
    Some(file.into_inner())
}

impl PrintLogo {
    /// The picture from an uploaded file of the type the server recognised at upload, or `None`
    /// when it cannot be decoded within the limits.
    pub fn from_upload(bytes: &[u8], media_type: &str) -> Option<Self> {
        let mut picture = decode_upload(bytes, media_type)?;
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

/// A workspace's logo as it is stored: the uploaded file, not yet decoded. Reading it is one
/// query; decoding it is work, so it is done with [`StoredLogo::print`] or
/// [`StoredLogo::decode`] only after the transaction that read it has ended.
pub struct StoredLogo {
    bytes: Vec<u8>,
    media_type: String,
    workspace_name: Option<String>,
}

impl StoredLogo {
    /// The logo for print, or `None` when it cannot be decoded within the limits. It decodes on
    /// the calling thread: call it from a blocking task.
    pub fn decode(self) -> Option<PrintLogo> {
        let logo = PrintLogo::from_upload(&self.bytes, &self.media_type)?;
        Some(PrintLogo {
            workspace_name: self.workspace_name,
            ..logo
        })
    }

    /// [`StoredLogo::decode`] away from the request threads.
    pub async fn print(self) -> Option<PrintLogo> {
        tokio::task::spawn_blocking(move || self.decode())
            .await
            .ok()
            .flatten()
    }
}

/// The stored logo of `workspace`, or `None` when it has none. The caller has already established
/// that the reader may see this workspace. Nothing is decoded here, so a transaction that reads
/// the logo holds its locks no longer for it.
pub async fn load(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<Option<StoredLogo>, sqlx::Error> {
    let row = sqlx::query_as::<_, (Vec<u8>, String, Option<String>)>(
        "SELECT logo, logo_media_type, display_name FROM workspaces
          WHERE id = $1 AND logo IS NOT NULL AND logo_media_type IS NOT NULL",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?;
    Ok(row.map(|(bytes, media_type, workspace_name)| StoredLogo {
        bytes,
        media_type,
        workspace_name: workspace_name.filter(|name| !name.trim().is_empty()),
    }))
}

/// The browser tab icon of `workspace`, made from the logo uploaded at `updated_at`, or `None` when
/// that logo is gone or cannot be decoded. The caller has already established that the reader may
/// see this workspace's logo. It takes the caller's connection rather than one of its own, so
/// requests that wait for their turn never wait for the pool as well.
pub async fn tab_icon(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
    updated_at: DateTime<Utc>,
) -> Result<TabIcon, sqlx::Error> {
    let mut icons = TAB_ICONS.lock().await;
    if let Some((_, _, icon)) = icons
        .iter()
        .find(|(owner, at, _)| owner == workspace && *at == updated_at)
    {
        return Ok(icon.clone());
    }
    let logo = sqlx::query_as::<_, (Vec<u8>, String)>(
        "SELECT logo, logo_media_type FROM workspaces
          WHERE id = $1 AND logo_updated_at = $2
            AND logo IS NOT NULL AND logo_media_type IS NOT NULL",
    )
    .bind(workspace)
    .bind(updated_at)
    .fetch_optional(connection)
    .await?;
    let Some((bytes, media_type)) = logo else {
        return Ok(None);
    };
    let owner = workspace.to_owned();
    // The lock goes with the work: a reader who leaves does not let a second decode start.
    Ok(tokio::task::spawn_blocking(move || {
        let icon: TabIcon = tab_icon_png(&bytes, &media_type).map(Arc::from);
        icons.retain(|(kept, _, _)| *kept != owner);
        if icons.len() >= TAB_ICONS_KEPT {
            icons.pop_front();
        }
        icons.push_back((owner, updated_at, icon.clone()));
        icon
    })
    .await
    .ok()
    .flatten())
}
