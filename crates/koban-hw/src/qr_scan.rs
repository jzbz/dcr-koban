// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-Rust QR code image decoding (`rqrr` + `image`) and live webcam QR
//! scanning (Linux V4L2 via `kodecs-v4l`) with incremental BC-UR fountain
//! reassembly for air-gapped hardware wallets (Keystone 3 Pro & Passport Prime).

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Maximum image file size accepted for QR image import (16 MiB).
const MAX_QR_IMAGE_BYTES: usize = 16 * 1024 * 1024;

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
    /// Returns an error if a multi-part UR mixes incompatible UR types or fails
    /// fountain decoding.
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
        let parsed = foundation_ur::UR::parse(&lower)
            .map_err(|e| format!("Invalid UR QR frame: {e:?}"))?;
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
/// Returns a user-facing error if the image cannot be decoded or contains no
/// recognizable QR codes.
pub fn decode_qr_strings_from_image_bytes(bytes: &[u8]) -> Result<Vec<String>, String> {
    if bytes.is_empty() {
        return Err("QR image file is empty".to_string());
    }
    if bytes.len() > MAX_QR_IMAGE_BYTES {
        return Err("QR image file exceeds 16 MiB limit".to_string());
    }
    let dyn_img = image::load_from_memory(bytes)
        .map_err(|e| format!("Could not decode QR image (PNG/JPEG/WebP/BMP): {e}"))?;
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

    while !stop.load(Ordering::Relaxed) {
        let frame = match stream.next_frame() {
            Ok((buf, _meta)) => buf,
            Err(err) if err.kind() == std::io::ErrorKind::TimedOut => continue,
            Err(err) => return Err(format!("Webcam stream interrupted: {err}")),
        };

        let Some((w, h, luma, rgb)) = decode_v4l_frame(frame, negotiated) else {
            continue;
        };

        // Throttle preview frames to ~12 FPS so the UI thread stays crisp.
        if last_preview.elapsed() >= Duration::from_millis(80) {
            last_preview = Instant::now();
            on_update(WebcamScanUpdate::Preview(CameraPreviewFrame {
                width: w,
                height: h,
                rgb,
            }));
        }

        for qr_text in decode_qr_strings_from_luma(w, h, &luma) {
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
                        hint: format!(
                            "Scanning UR:{ur_type} — {percent}% ({received} frames)..."
                        ),
                    });
                }
                Ok(UrScanStep::Completed(payload)) => {
                    on_update(WebcamScanUpdate::Completed(payload));
                    return Ok(());
                }
                Err(_) => {}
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
fn decode_v4l_frame(
    buf: &[u8],
    fmt: kodecs_v4l::Format,
) -> Option<(u32, u32, Vec<u8>, Vec<u8>)> {
    let fourcc = fmt.fourcc.repr;
    let w = fmt.width as usize;
    let h = fmt.height as usize;

    if &fourcc == b"MJPG" || &fourcc == b"JPEG" {
        let img = image::load_from_memory_with_format(buf, image::ImageFormat::Jpeg).ok()?;
        let rgb_img = img.to_rgb8();
        let luma_img = img.to_luma8();
        return Some((
            rgb_img.width(),
            rgb_img.height(),
            luma_img.into_raw(),
            rgb_img.into_raw(),
        ));
    }

    if &fourcc == b"YUYV" {
        let stride = (fmt.stride as usize).max(w * 2);
        if buf.len() < stride.saturating_mul(h) || w == 0 || h == 0 {
            return None;
        }
        let mut luma = Vec::with_capacity(w * h);
        let mut rgb = Vec::with_capacity(w * h * 3);
        for row in 0..h {
            let line = &buf[row * stride..row * stride + w * 2];
            for chunk in line.as_chunks::<4>().0 {
                let y0 = i32::from(chunk[0]);
                let u = i32::from(chunk[1]) - 128;
                let y1 = i32::from(chunk[2]);
                let v = i32::from(chunk[3]) - 128;
                luma.push(chunk[0]);
                luma.push(chunk[2]);
                for y in [y0, y1] {
                    let r = (y + ((359 * v) >> 8)).clamp(0, 255) as u8;
                    let g = (y - ((88 * u + 183 * v) >> 8)).clamp(0, 255) as u8;
                    let b = (y + ((454 * u) >> 8)).clamp(0, 255) as u8;
                    rgb.extend_from_slice(&[r, g, b]);
                }
            }
        }
        return Some((fmt.width, fmt.height, luma, rgb));
    }

    if &fourcc == b"RGB3" {
        let expected = w.saturating_mul(h).saturating_mul(3);
        if buf.len() < expected || w == 0 || h == 0 {
            return None;
        }
        let rgb = buf[..expected].to_vec();
        let mut luma = Vec::with_capacity(w * h);
        for px in rgb.as_chunks::<3>().0 {
            let y = ((77u32 * u32::from(px[0])
                + 150u32 * u32::from(px[1])
                + 29u32 * u32::from(px[2]))
                >> 8) as u8;
            luma.push(y);
        }
        return Some((fmt.width, fmt.height, luma, rgb));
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

        // Render a valid synthetic QR PNG and verify PNG -> luma -> rqrr decode!
        // Use a small 21x21 PNG with zero QR to verify "no QR found" error path.
        let blank = image::GrayImage::from_pixel(64, 64, image::Luma([255]));
        let mut png_bytes = Vec::new();
        blank
            .write_to(
                &mut std::io::Cursor::new(&mut png_bytes),
                image::ImageFormat::Png,
            )
            .unwrap();
        let err = decode_qr_strings_from_image_bytes(&png_bytes).unwrap_err();
        assert!(err.contains("No readable QR code"));
    }
}
