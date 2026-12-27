// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-Rust QR code image decoding (`rqrr` + `image`) and live webcam QR
//! scanning (Linux V4L2 via `kodecs-v4l`) with incremental BC-UR fountain
//! reassembly for air-gapped hardware wallets (Keystone 3 Pro & Passport Prime).

use std::collections::HashSet;
use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

/// Maximum image file size accepted for QR image import (16 MiB).
const MAX_QR_IMAGE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum decoded image width or height accepted by `image::Limits` (blocks decompression bombs).
const MAX_QR_IMAGE_DIMENSION: u32 = 4096;
/// Maximum decoded image allocation budget (64 MiB).
const MAX_QR_IMAGE_ALLOC_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum single UR QR text length accepted before bytewords decoding.
pub(crate) const MAX_UR_FRAME_TEXT_LEN: usize = 8192;
/// Maximum BC-UR fountain `sequence_count` (`parts`) accepted before calling `foundation_ur`.
pub(crate) const MAX_UR_FOUNTAIN_PARTS: usize = 512;
/// Maximum reassembled BC-UR payload size (512 KiB).
pub(crate) const MAX_UR_MESSAGE_BYTES: usize = 512 * 1024;
/// Maximum single BC-UR fountain fragment payload byte length.
pub(crate) const MAX_UR_FRAGMENT_BYTES: usize = 2048;
/// Maximum distinct multi-part frames retained in [`UrScanAccumulator`].
const MAX_UR_SEEN_FRAMES: usize = 2048;

/// Pre-validates a lowercase `ur:...` string before handing it to
/// `foundation_ur::Decoder::receive`.
///
/// `foundation-ur 0.4.0` allocates `part.data.len() * part.sequence_count`
/// without an upper bound, so untrusted QR codes must be validated here first.
pub(crate) fn validate_ur_frame_bounds(ur_lower: &str) -> Result<(), String> {
    let rest = ur_lower
        .strip_prefix("ur:")
        .ok_or_else(|| "Invalid UR prefix".to_string())?;
    let mut segs = rest.split('/');
    let ur_type = segs.next().unwrap_or("");
    if ur_type.is_empty()
        || !ur_type
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err("Invalid UR type identifier".to_string());
    }
    let second = segs
        .next()
        .ok_or_else(|| "Incomplete UR payload".to_string())?;
    let third = segs.next();
    if segs.next().is_some() {
        return Err("Unexpected extra path segments in UR".to_string());
    }

    match third {
        None => {
            // Single-part UR: bytewords minimal uses 2 chars per byte + 8-char CRC32.
            let max_chars = MAX_UR_MESSAGE_BYTES.saturating_mul(2).saturating_add(64);
            if second.len() > max_chars {
                return Err("Single-part UR payload exceeds 512 KiB safety limit".to_string());
            }
            Ok(())
        }
        Some(bytewords) => {
            if ur_lower.len() > MAX_UR_FRAME_TEXT_LEN {
                return Err(format!(
                    "Multi-part UR frame exceeds {MAX_UR_FRAME_TEXT_LEN}-character safety limit"
                ));
            }
            let (seq_str, len_str) = second
                .split_once('-')
                .ok_or_else(|| "Invalid multi-part UR sequence header".to_string())?;
            let path_seq: u32 = seq_str
                .parse()
                .map_err(|_| "Invalid UR sequence number".to_string())?;
            let path_len: u32 = len_str
                .parse()
                .map_err(|_| "Invalid UR part count".to_string())?;
            if path_seq == 0 || path_len == 0 || (path_len as usize) > MAX_UR_FOUNTAIN_PARTS {
                return Err(format!(
                    "UR fountain part count {path_len} exceeds safety limit ({MAX_UR_FOUNTAIN_PARTS})"
                ));
            }

            let cbor = foundation_ur::bytewords::decode(
                bytewords,
                foundation_ur::bytewords::Style::Minimal,
            )
            .map_err(|e| format!("Invalid UR fountain bytewords: {e:?}"))?;

            let mut d = minicbor::Decoder::new(&cbor);
            let arr_len = d
                .array()
                .map_err(|e| format!("Invalid UR fountain CBOR header: {e}"))?;
            if arr_len != Some(5) {
                return Err("UR fountain part must be a 5-element CBOR array".to_string());
            }
            let cbor_seq = d
                .u32()
                .map_err(|e| format!("Invalid UR fountain sequence: {e}"))?;
            let cbor_parts = d
                .u32()
                .map_err(|e| format!("Invalid UR fountain part count: {e}"))?;
            let msg_len = d
                .u32()
                .map_err(|e| format!("Invalid UR fountain message length: {e}"))?;
            let _checksum = d
                .u32()
                .map_err(|e| format!("Invalid UR fountain checksum: {e}"))?;
            let data = d
                .bytes()
                .map_err(|e| format!("Invalid UR fountain fragment bytes: {e}"))?;
            if d.position() != cbor.len() {
                return Err("Trailing bytes in UR fountain part".to_string());
            }

            if cbor_seq == 0
                || cbor_parts == 0
                || cbor_seq != path_seq
                || cbor_parts != path_len
                || (cbor_parts as usize) > MAX_UR_FOUNTAIN_PARTS
            {
                return Err("UR fountain sequence/count metadata out of bounds".to_string());
            }
            if msg_len == 0 || (msg_len as usize) > MAX_UR_MESSAGE_BYTES {
                return Err(format!(
                    "UR fountain message length {msg_len} exceeds {MAX_UR_MESSAGE_BYTES}-byte safety limit"
                ));
            }
            if data.is_empty() || data.len() > MAX_UR_FRAGMENT_BYTES {
                return Err(format!(
                    "UR fountain fragment size {} exceeds {MAX_UR_FRAGMENT_BYTES}-byte safety limit",
                    data.len()
                ));
            }
            let Some(alloc_bytes) = data.len().checked_mul(cbor_parts as usize) else {
                return Err("UR fountain allocation size overflow".to_string());
            };
            if alloc_bytes > MAX_UR_MESSAGE_BYTES.saturating_add(MAX_UR_FRAGMENT_BYTES)
                || (msg_len as usize) > alloc_bytes
            {
                return Err("UR fountain dimensions exceed safety bounds".to_string());
            }
            Ok(())
        }
    }
}

/// Decodes an image with strict pixel-dimension and allocation caps to prevent
/// PNG/JPEG/WebP/BMP decompression bombs.
fn decode_bounded_image(
    bytes: &[u8],
    explicit_format: Option<image::ImageFormat>,
) -> Result<image::DynamicImage, String> {
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_QR_IMAGE_DIMENSION);
    limits.max_image_height = Some(MAX_QR_IMAGE_DIMENSION);
    limits.max_alloc = Some(MAX_QR_IMAGE_ALLOC_BYTES);

    let mut reader = match explicit_format {
        Some(fmt) => image::ImageReader::with_format(Cursor::new(bytes), fmt),
        None => image::ImageReader::new(Cursor::new(bytes))
            .with_guessed_format()
            .map_err(|e| format!("Could not detect QR image format: {e}"))?,
    };
    reader.limits(limits);
    reader
        .decode()
        .map_err(|e| format!("Could not decode QR image (PNG/JPEG/WebP/BMP): {e}"))
}

/// Decoded RGB24 preview frame emitted by [`scan_qr_from_webcam`] for live UI
/// camera feedback.
#[derive(Clone, Debug)]
pub struct CameraPreviewFrame {
    /// Width of the RGB preview frame in pixels.
    pub width: u32,
    /// Height of the RGB preview frame in pixels.
    pub height: u32,
    /// Tightly packed `width * height * 3` RGB8 pixel bytes.
    pub rgb: Vec<u8>,
}

/// Incremental status event emitted by [`scan_qr_from_webcam`].
#[derive(Clone, Debug)]
pub enum WebcamScanUpdate {
    /// Live preview image frame for the camera viewfinder.
    Preview(CameraPreviewFrame),
    /// Multi-part BC-UR fountain decoding progress.
    Progress {
        /// Number of distinct UR frames absorbed so far.
        received: usize,
        /// Estimated completion percentage (`0..=100`).
        percent: u8,
        /// Human-readable status hint.
        hint: String,
    },
    /// Scanning completed with the decoded QR text or reassembled single-part
    /// `UR:<TYPE>/...` string.
    Completed(String),
}

/// Incremental scanner accumulator handling single-part QR codes (plain text,
/// `dpub`/`tpub`, single-part `UR:...`) and multi-part animated BC-UR fountain
/// sequences (`UR:<TYPE>/<seq>-<len>/...`).
#[derive(Default)]
pub struct UrScanAccumulator {
    decoder: foundation_ur::Decoder,
    ur_type: Option<String>,
    seen_frames: HashSet<String>,
    received_count: usize,
}

/// Outcome of feeding one decoded QR payload string into [`UrScanAccumulator`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UrScanStep {
    /// Frame was a duplicate of an already-absorbed frame.
    Duplicate,
    /// Multi-part UR needs additional frames.
    InProgress {
        /// Number of unique UR frames received so far.
        received: usize,
        /// Estimated progress percentage (`1..=99`).
        percent: u8,
        /// UR type being assembled (e.g. `"dcr-accounts"`).
        ur_type: String,
    },
    /// Scanning is complete; payload is either the raw QR text or a canonical
    /// single-part `UR:<TYPE>/...` string holding the reassembled CBOR payload.
    Completed(String),
}

impl UrScanAccumulator {
    /// Creates an empty QR / BC-UR scan accumulator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds one QR payload string into the accumulator.
    ///
    /// # Errors
    /// Returns an error if a multi-part UR exceeds safety limits, mixes
    /// incompatible UR types, or fails fountain decoding.
    pub fn push(&mut self, raw: &str) -> Result<UrScanStep, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(UrScanStep::Duplicate);
        }

        if !trimmed
            .get(..3)
            .is_some_and(|p| p.eq_ignore_ascii_case("ur:"))
        {
            return Ok(UrScanStep::Completed(trimmed.to_string()));
        }

        let lower = trimmed.to_ascii_lowercase();
        validate_ur_frame_bounds(&lower)?;

        let parsed =
            foundation_ur::UR::parse(&lower).map_err(|e| format!("Invalid UR QR frame: {e:?}"))?;
        let ur_type = parsed.as_type().to_string();

        match parsed {
            foundation_ur::UR::SinglePart { .. }
            | foundation_ur::UR::SinglePartDeserialized { .. } => {
                Ok(UrScanStep::Completed(trimmed.to_ascii_uppercase()))
            }
            foundation_ur::UR::MultiPart { .. }
            | foundation_ur::UR::MultiPartDeserialized { .. } => {
                if let Some(ref active) = self.ur_type {
                    if active != &ur_type {
                        // Reset cleanly if user switched to a different QR code.
                        self.decoder = foundation_ur::Decoder::default();
                        self.seen_frames.clear();
                        self.received_count = 0;
                        self.ur_type = Some(ur_type.clone());
                    }
                } else {
                    self.ur_type = Some(ur_type.clone());
                }

                if self.seen_frames.contains(&lower) {
                    return Ok(UrScanStep::Duplicate);
                }
                if self.seen_frames.len() >= MAX_UR_SEEN_FRAMES {
                    return Err(
                        "Too many multi-part UR frames scanned without completing — restart scanning"
                            .to_string(),
                    );
                }

                self.decoder
                    .receive(parsed)
                    .map_err(|e| format!("UR fountain decode error: {e:?}"))?;
                self.seen_frames.insert(lower);
                self.received_count += 1;

                if self.decoder.is_complete() {
                    let message = self
                        .decoder
                        .message()
                        .map_err(|e| format!("UR message extraction error: {e:?}"))?
                        .ok_or_else(|| "UR completed with empty payload".to_string())?;
                    if message.len() > MAX_UR_MESSAGE_BYTES {
                        return Err(format!(
                            "Reassembled UR payload exceeds {MAX_UR_MESSAGE_BYTES}-byte limit"
                        ));
                    }
                    let bw = foundation_ur::bytewords::encode(
                        message,
                        foundation_ur::bytewords::Style::Minimal,
                    );
                    let assembled = format!(
                        "UR:{}/{}",
                        ur_type.to_ascii_uppercase(),
                        bw.to_ascii_uppercase()
                    );
                    return Ok(UrScanStep::Completed(assembled));
                }

                let pct = (self.decoder.estimated_percent_complete() * 100.0)
                    .round()
                    .clamp(1.0, 99.0) as u8;
                Ok(UrScanStep::InProgress {
                    received: self.received_count,
                    percent: pct,
                    ur_type,
                })
            }
        }
    }
}

/// Decodes all QR code payload strings found in an encoded image (PNG, JPEG,
/// WebP, or BMP).
///
/// # Errors
/// Returns a user-facing error if the image exceeds size/dimension limits,
/// cannot be decoded, or contains no recognizable QR codes.
pub fn decode_qr_strings_from_image_bytes(bytes: &[u8]) -> Result<Vec<String>, String> {
    if bytes.is_empty() {
        return Err("QR image file is empty".to_string());
    }
    if bytes.len() > MAX_QR_IMAGE_BYTES {
        return Err("QR image file exceeds 16 MiB limit".to_string());
    }
    let dyn_img = decode_bounded_image(bytes, None)?;
    let gray = dyn_img.to_luma8();
    let (w, h) = gray.dimensions();
    let found = decode_qr_strings_from_luma(w, h, gray.as_raw());
    if found.is_empty() {
        return Err(
            "No readable QR code found in the selected image — try a clearer crop or paste the UR text"
                .to_string(),
        );
    }
    Ok(found)
}

/// Decodes all QR code payload strings present in an 8-bit grayscale (`luma8`)
/// image buffer of size `width * height`.
#[must_use]
pub fn decode_qr_strings_from_luma(width: u32, height: u32, luma: &[u8]) -> Vec<String> {
    let w = width as usize;
    let h = height as usize;
    if w == 0 || h == 0 || luma.len() < w.saturating_mul(h) {
        return Vec::new();
    }
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| luma[y * w + x]);
    let grids = prepared.detect_grids();
    let mut results = Vec::new();
    for grid in grids {
        if let Ok((_, content)) = grid.decode() {
            let trimmed = content.trim();
            if !trimmed.is_empty() {
                results.push(trimmed.to_string());
            }
        }
    }
    results
}

/// Lists detected local webcam device labels (Linux V4L2 `/dev/video*` capture
/// nodes; empty on unsupported platforms).
#[must_use]
pub fn list_webcam_devices() -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        kodecs_v4l::context::enum_devices()
            .into_iter()
            .filter_map(|node| {
                let dev = kodecs_v4l::Device::with_path(node.path()).ok()?;
                let caps = dev.query_caps().ok()?;
                if !caps
                    .capabilities
                    .contains(kodecs_v4l::capability::Flags::VIDEO_CAPTURE)
                {
                    return None;
                }
                let label = node
                    .name()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| node.path().display().to_string());
                Some(label)
            })
            .collect()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

/// Captures frames from the first available local webcam until either a
/// complete QR / BC-UR payload is decoded, `stop` is set to `true`, or an
/// unrecoverable camera error occurs.
///
/// # Errors
/// Returns an actionable user-facing error if no webcam is available or capture
/// fails to initialize.
#[cfg(target_os = "linux")]
pub fn scan_qr_from_webcam<F>(stop: Arc<AtomicBool>, mut on_update: F) -> Result<(), String>
where
    F: FnMut(WebcamScanUpdate),
{
    use std::num::NonZeroU32;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    use kodecs_v4l::capability::Flags as CapFlags;
    use kodecs_v4l::io::mmap::Stream;
    use kodecs_v4l::{Device, Format, FourCC};

    let mut chosen_dev = None;
    for node in kodecs_v4l::context::enum_devices() {
        let Ok(dev) = Device::with_path(node.path()) else {
            continue;
        };
        let Ok(caps) = dev.query_caps() else {
            continue;
        };
        if caps.capabilities.contains(CapFlags::VIDEO_CAPTURE)
            && caps.capabilities.contains(CapFlags::STREAMING)
        {
            chosen_dev = Some(dev);
            break;
        }
    }

    let dev = chosen_dev.ok_or_else(|| {
        "No webcam detected — use Load QR Image, Import File, or Paste UR instead".to_string()
    })?;

    // Prefer 640x480 YUYV (zero-decode luma extraction) or MJPG (widely supported).
    let negotiated = dev
        .set_format(&Format::new(640, 480, FourCC::new(b"YUYV")))
        .or_else(|_| dev.set_format(&Format::new(640, 480, FourCC::new(b"MJPG"))))
        .or_else(|_| dev.format())
        .map_err(|e| format!("Failed to configure webcam capture format: {e}"))?;

    let mut stream = Stream::new(
        &dev,
        NonZeroU32::new(4).expect("4 is non-zero"),
        Some(Duration::from_millis(250)),
    )
    .map_err(|e| format!("Failed to start webcam stream: {e}"))?;

    let mut acc = UrScanAccumulator::new();
    let mut last_preview = Instant::now() - Duration::from_secs(1);
    let mut last_err_hint = Instant::now() - Duration::from_secs(2);

    while !stop.load(Ordering::Relaxed) {
        let frame = match stream.next_frame() {
            Ok((buf, _meta)) => buf,
            Err(err) if err.kind() == std::io::ErrorKind::TimedOut => continue,
            Err(err) => return Err(format!("Webcam stream interrupted: {err}")),
        };

        // Throttle preview RGB conversion to ~12 FPS so non-preview frames avoid RGB24 allocation.
        let need_rgb = last_preview.elapsed() >= Duration::from_millis(80);
        let Some(decoded) = decode_v4l_frame(frame, negotiated, need_rgb) else {
            continue;
        };

        if let Some(rgb) = decoded.rgb {
            last_preview = Instant::now();
            on_update(WebcamScanUpdate::Preview(CameraPreviewFrame {
                width: decoded.width,
                height: decoded.height,
                rgb,
            }));
        }

        for qr_text in decode_qr_strings_from_luma(decoded.width, decoded.height, &decoded.luma) {
            match acc.push(&qr_text) {
                Ok(UrScanStep::Duplicate) => {}
                Ok(UrScanStep::InProgress {
                    received,
                    percent,
                    ur_type,
                }) => {
                    on_update(WebcamScanUpdate::Progress {
                        received,
                        percent,
                        hint: format!("Scanning UR:{ur_type} — {percent}% ({received} frames)..."),
                    });
                }
                Ok(UrScanStep::Completed(payload)) => {
                    on_update(WebcamScanUpdate::Completed(payload));
                    return Ok(());
                }
                Err(err) => {
                    if last_err_hint.elapsed() >= Duration::from_millis(750) {
                        last_err_hint = Instant::now();
                        on_update(WebcamScanUpdate::Progress {
                            received: acc.received_count,
                            percent: 0,
                            hint: format!("Ignored invalid QR frame: {err}"),
                        });
                    }
                }
            }
        }
    }

    Ok(())
}

/// Fallback webcam scanner on platforms without V4L2.
///
/// # Errors
/// Always returns a user-facing fallback error directing users to QR Image /
/// File / Paste import.
#[cfg(not(target_os = "linux"))]
pub fn scan_qr_from_webcam<F>(_stop: Arc<AtomicBool>, _on_update: F) -> Result<(), String>
where
    F: FnMut(WebcamScanUpdate),
{
    Err(
        "Live webcam QR scanning is currently available on Linux — use Load QR Image, Import File, or Paste UR"
            .to_string(),
    )
}

#[cfg(target_os = "linux")]
struct DecodedV4lFrame {
    width: u32,
    height: u32,
    luma: Vec<u8>,
    rgb: Option<Vec<u8>>,
}

#[cfg(target_os = "linux")]
fn decode_v4l_frame(
    buf: &[u8],
    fmt: kodecs_v4l::Format,
    need_rgb: bool,
) -> Option<DecodedV4lFrame> {
    let fourcc = fmt.fourcc.repr;
    let w = fmt.width as usize;
    let h = fmt.height as usize;

    if &fourcc == b"MJPG" || &fourcc == b"JPEG" {
        let img = decode_bounded_image(buf, Some(image::ImageFormat::Jpeg)).ok()?;
        let luma_img = img.to_luma8();
        let (lw, lh) = luma_img.dimensions();
        let rgb = need_rgb.then(|| img.to_rgb8().into_raw());
        return Some(DecodedV4lFrame {
            width: lw,
            height: lh,
            luma: luma_img.into_raw(),
            rgb,
        });
    }

    if &fourcc == b"YUYV" {
        // YUYV packs 2 pixels into 4 bytes; require even width to keep row strides aligned.
        if w < 2 || w % 2 != 0 || h == 0 {
            return None;
        }
        let stride = (fmt.stride as usize).max(w * 2);
        if buf.len() < stride.saturating_mul(h) {
            return None;
        }
        let mut luma = Vec::with_capacity(w * h);
        let mut rgb = need_rgb.then(|| Vec::with_capacity(w * h * 3));
        for row in 0..h {
            let line = &buf[row * stride..row * stride + w * 2];
            for chunk in line.as_chunks::<4>().0 {
                luma.push(chunk[0]);
                luma.push(chunk[2]);
                if let Some(ref mut rgb_out) = rgb {
                    let y0 = i32::from(chunk[0]);
                    let u = i32::from(chunk[1]) - 128;
                    let y1 = i32::from(chunk[2]);
                    let v = i32::from(chunk[3]) - 128;
                    for y in [y0, y1] {
                        let r = (y + ((359 * v) >> 8)).clamp(0, 255) as u8;
                        let g = (y - ((88 * u + 183 * v) >> 8)).clamp(0, 255) as u8;
                        let b = (y + ((454 * u) >> 8)).clamp(0, 255) as u8;
                        rgb_out.extend_from_slice(&[r, g, b]);
                    }
                }
            }
        }
        return Some(DecodedV4lFrame {
            width: fmt.width,
            height: fmt.height,
            luma,
            rgb,
        });
    }

    if &fourcc == b"RGB3" {
        let expected = w.saturating_mul(h).saturating_mul(3);
        if buf.len() < expected || w == 0 || h == 0 {
            return None;
        }
        let slice = &buf[..expected];
        let mut luma = Vec::with_capacity(w * h);
        for px in slice.as_chunks::<3>().0 {
            let y =
                ((77u32 * u32::from(px[0]) + 150u32 * u32::from(px[1]) + 29u32 * u32::from(px[2]))
                    >> 8) as u8;
            luma.push(y);
        }
        let rgb = need_rgb.then(|| slice.to_vec());
        return Some(DecodedV4lFrame {
            width: fmt.width,
            height: fmt.height,
            luma,
            rgb,
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qr_luma_and_png_image_roundtrip_and_multipart_ur_accumulator() {
        // Generate a multi-part BC-UR payload and test UrScanAccumulator.
        let payload = vec![0xab; 240];
        let mut enc = foundation_ur::Encoder::new();
        enc.start("dcr-signed-tx", &payload, 60);
        let mut acc = UrScanAccumulator::new();
        let mut completed = None;
        for _ in 0..20 {
            let part = enc.next_part().to_string().to_ascii_uppercase();
            match acc.push(&part).unwrap() {
                UrScanStep::Completed(ur) => {
                    completed = Some(ur);
                    break;
                }
                UrScanStep::InProgress { received, .. } => assert!(received >= 1),
                UrScanStep::Duplicate => {}
            }
        }
        let single_ur = completed.expect("multipart UR must complete");
        assert!(single_ur.starts_with("UR:DCR-SIGNED-TX/"));

        // Verify decode_qr_strings_from_image_bytes rejects invalid/empty input cleanly.
        assert!(decode_qr_strings_from_image_bytes(&[]).is_err());
        assert!(decode_qr_strings_from_image_bytes(b"not an image").is_err());

        // Render a valid synthetic PNG with zero QR to verify "no QR found" error path.
        let blank = image::GrayImage::from_pixel(64, 64, image::Luma([255]));
        let mut png_bytes = Vec::new();
        blank
            .write_to(&mut Cursor::new(&mut png_bytes), image::ImageFormat::Png)
            .unwrap();
        let err = decode_qr_strings_from_image_bytes(&png_bytes).unwrap_err();
        assert!(err.contains("No readable QR code"));
    }

    #[test]
    fn ur_fountain_bounds_reject_hostile_part_counts_and_message_lengths() {
        // Craft a single-QR multi-GB allocation bomb: seq=1, parts=1_000_000, msg_len=1_000_000_000.
        let mut cbor = Vec::new();
        minicbor::Encoder::new(&mut cbor)
            .array(5)
            .unwrap()
            .u32(1)
            .unwrap()
            .u32(1_000_000)
            .unwrap()
            .u32(1_000_000_000)
            .unwrap()
            .u32(0)
            .unwrap()
            .bytes(&[0xaa; 100])
            .unwrap();
        let bw = foundation_ur::bytewords::encode(&cbor, foundation_ur::bytewords::Style::Minimal);
        let hostile = format!("UR:DCR-SIGNED-TX/1-1000000/{}", bw.to_ascii_uppercase());

        let mut acc = UrScanAccumulator::new();
        assert!(acc.push(&hostile).is_err());

        // Also reject parts=200 with oversized message_len > 512 KiB.
        let mut cbor2 = Vec::new();
        minicbor::Encoder::new(&mut cbor2)
            .array(5)
            .unwrap()
            .u32(1)
            .unwrap()
            .u32(200)
            .unwrap()
            .u32(600_000)
            .unwrap()
            .u32(0)
            .unwrap()
            .bytes(&[0xbb; 100])
            .unwrap();
        let bw2 =
            foundation_ur::bytewords::encode(&cbor2, foundation_ur::bytewords::Style::Minimal);
        let hostile2 = format!("UR:DCR-SIGNED-TX/1-200/{}", bw2.to_ascii_uppercase());
        assert!(acc.push(&hostile2).is_err());
    }

    #[test]
    fn image_limits_reject_oversized_png_dimensions() {
        // Construct a minimal PNG header claiming 5000x5000 (exceeds 4096x4096 limit).
        let mut png = Vec::new();
        png.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&5000u32.to_be_bytes());
        png.extend_from_slice(&5000u32.to_be_bytes());
        png.extend_from_slice(&[8, 0, 0, 0, 0]); // 8-bit grayscale
        png.extend_from_slice(&0u32.to_be_bytes()); // dummy CRC
        assert!(decode_qr_strings_from_image_bytes(&png).is_err());
    }
}
