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
/// The side of the square picture a link preview and a phone's home screen show for the workspace's
/// public page, in pixels: more than the 300 px the large preview services ask for, and small
/// enough that chat apps show it as a thumbnail beside the page's title.
pub const SHARE_IMAGE_SIDE: u32 = 600;
/// The ground kept clear to the left and right of the logo in that picture, in pixels: a home
/// screen rounds the corners off, and a preview crops to a circle in places.
const SHARE_IMAGE_MARGIN: u32 = 96;
/// The tallest the logo is drawn in that picture, in pixels. Some previews show only a wide band
/// across the middle of the picture (1.91 to 1, so 314 of its 600 rows); the logo stays inside it.
const SHARE_LOGO_HEIGHT: u32 = 288;
/// The share pictures kept in memory, one per workspace: a few tens of kilobytes each.
const SHARE_IMAGES_KEPT: usize = 32;
/// The ground of the share picture under a logo with a transparent edge: white, and near black
/// under a logo drawn for a dark page.
const SHARE_GROUND_LIGHT: [u8; 3] = [255, 255, 255];
const SHARE_GROUND_DARK: [u8; 3] = [17, 17, 17];
/// The mean brightness, of 255, from which a logo counts as drawn for a dark page.
const LIGHT_LOGO_FROM: u64 = 200;
/// The alpha, of 255, from which a pixel on the logo's edge counts as opaque: a file saved with a
/// ground of its own (every JPEG, and a PNG without transparency) is opaque all the way round.
const OPAQUE_EDGE_FROM: u8 = 250;

/// Logos decoded for an email at once: decoding the largest accepted picture takes some 65 MB.
const EMAIL_LOGO_TURNS: usize = 1;

static EMAIL_LOGOS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(EMAIL_LOGO_TURNS);

/// A finished picture made from a logo; `None` for a logo that cannot be decoded.
type Rendered = Option<Arc<[u8]>>;

/// Finished pictures by workspace and the time its logo was uploaded, newest last. Anyone can ask
/// for a public one, so each logo is decoded once, and the lock lets one decode run at a time.
type RenderedByLogo = tokio::sync::Mutex<VecDeque<(String, DateTime<Utc>, Rendered)>>;

static TAB_ICONS: RenderedByLogo = tokio::sync::Mutex::const_new(VecDeque::new());
static SHARE_IMAGES: RenderedByLogo = tokio::sync::Mutex::const_new(VecDeque::new());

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

/// The ground the share picture puts around `logo`. A logo that is opaque all the way round its
/// edge brings a ground of its own, and the picture continues it: the mean colour of that edge,
/// so a dark mark saved on white stays on white and no frame shows around the file. A logo with
/// a transparent edge has none: it stands on white, or on near black when what it draws is light.
fn share_ground(logo: &image::RgbaImage) -> [u8; 3] {
    let (width, height) = logo.dimensions();
    let (mut edge, mut edge_pixels, mut opaque_edge) = ([0_u64; 3], 0_u64, true);
    // Each pixel counts by how much of it is drawn, so a transparent ground says nothing.
    let (mut brightness, mut drawn) = (0_u64, 0_u64);
    for (x, y, pixel) in logo.enumerate_pixels() {
        let [red, green, blue, alpha] = pixel.0.map(u64::from);
        brightness += alpha * (299 * red + 587 * green + 114 * blue) / 1000;
        drawn += alpha;
        if x == 0 || y == 0 || x + 1 == width || y + 1 == height {
            opaque_edge &= pixel.0[3] >= OPAQUE_EDGE_FROM;
            for (sum, channel) in edge.iter_mut().zip([red, green, blue]) {
                *sum += channel;
            }
            edge_pixels += 1;
        }
    }
    if opaque_edge && edge_pixels > 0 {
        edge.map(|sum| u8::try_from(sum / edge_pixels).unwrap_or(u8::MAX))
    } else if drawn > 0 && brightness / drawn >= LIGHT_LOGO_FROM {
        SHARE_GROUND_DARK
    } else {
        SHARE_GROUND_LIGHT
    }
}

/// The picture a link preview shows for the workspace's public page, and a phone's home screen for
/// its shortcut: an opaque square PNG with the whole logo centred on a plain ground
/// ([`share_ground`]). `None` when the file cannot be decoded within the limits. It decodes on
/// the calling thread: call it from a blocking task.
fn share_image_png(bytes: &[u8], media_type: &str) -> Option<Vec<u8>> {
    let logo = decode_upload(bytes, media_type)?
        .resize(
            SHARE_IMAGE_SIDE - 2 * SHARE_IMAGE_MARGIN,
            SHARE_LOGO_HEIGHT,
            FilterType::Lanczos3,
        )
        .into_rgba8();
    let [red, green, blue] = share_ground(&logo);
    let mut picture = image::RgbaImage::from_pixel(
        SHARE_IMAGE_SIDE,
        SHARE_IMAGE_SIDE,
        image::Rgba([red, green, blue, u8::MAX]),
    );
    image::imageops::overlay(
        &mut picture,
        &logo,
        i64::from((SHARE_IMAGE_SIDE - logo.width()) / 2),
        i64::from((SHARE_IMAGE_SIDE - logo.height()) / 2),
    );
    let mut file = Cursor::new(Vec::new());
    image::DynamicImage::ImageRgba8(picture)
        .into_rgb8()
        .write_to(&mut file, ImageFormat::Png)
        .ok()?;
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

    /// The colour the logo stands on: the ground it brings, or the one it was drawn for.
    pub fn ground(&self) -> [u8; 3] {
        image::RgbaImage::from_raw(self.width, self.height, self.rgba.clone())
            .map_or(SHARE_GROUND_LIGHT, |picture| share_ground(&picture))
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

    /// [`StoredLogo::decode`] for an email, away from the request threads and one at a time. It may
    /// wait, so call it with no database connection held. A PDF decodes its logo under the turn of
    /// its file instead (`crate::file_turns`).
    pub async fn print(self) -> Option<PrintLogo> {
        // The semaphore is never closed. The turn goes with the work, which a reader who leaves does
        // not end.
        let turn = EMAIL_LOGOS.acquire().await.ok()?;
        tokio::task::spawn_blocking(move || {
            let _turn = turn;
            self.decode()
        })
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
) -> Result<Rendered, sqlx::Error> {
    rendered(
        &TAB_ICONS,
        TAB_ICONS_KEPT,
        tab_icon_png,
        connection,
        workspace,
        updated_at,
    )
    .await
}

/// The picture a link preview shows for `workspace`'s public page, made from the logo uploaded at
/// `updated_at`, or `None` when that logo is gone or cannot be decoded. The same rules as
/// [`tab_icon`]: the caller has already established that the reader may see this workspace's logo.
pub async fn share_image(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
    updated_at: DateTime<Utc>,
) -> Result<Rendered, sqlx::Error> {
    rendered(
        &SHARE_IMAGES,
        SHARE_IMAGES_KEPT,
        share_image_png,
        connection,
        workspace,
        updated_at,
    )
    .await
}

/// The picture `render` makes from the logo `workspace` uploaded at `updated_at`: from `cache`
/// when it is there, and otherwise made once and kept among the newest `kept`.
async fn rendered(
    cache: &'static RenderedByLogo,
    kept: usize,
    render: fn(&[u8], &str) -> Option<Vec<u8>>,
    connection: &mut sqlx::PgConnection,
    workspace: &str,
    updated_at: DateTime<Utc>,
) -> Result<Rendered, sqlx::Error> {
    let mut icons = cache.lock().await;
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
        let icon: Rendered = render(&bytes, &media_type).map(Arc::from);
        icons.retain(|(held, _, _)| *held != owner);
        if icons.len() >= kept {
            icons.pop_front();
        }
        icons.push_back((owner, updated_at, icon.clone()));
        icon
    })
    .await
    .ok()
    .flatten())
}
