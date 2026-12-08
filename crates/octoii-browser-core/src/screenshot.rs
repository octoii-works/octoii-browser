use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::BrowserError;

const MAX_IMAGE_BYTES: usize = 4_194_304;
const MAX_DECODED_BYTES: usize = 128 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "format", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScreenshotFormat {
    Jpeg {
        #[serde(default = "default_jpeg_quality")]
        #[schemars(range(min = 30, max = 95))]
        quality: u8,
    },
    Png,
}

const fn default_jpeg_quality() -> u8 {
    75
}

impl Default for ScreenshotFormat {
    fn default() -> Self {
        Self::Jpeg {
            quality: default_jpeg_quality(),
        }
    }
}

impl ScreenshotFormat {
    #[must_use]
    pub const fn mime_type(self) -> &'static str {
        match self {
            Self::Jpeg { .. } => "image/jpeg",
            Self::Png => "image/png",
        }
    }

    #[must_use]
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::Jpeg { .. } => "jpg",
            Self::Png => "png",
        }
    }

    /// # Errors
    /// Returns a policy error when JPEG quality is outside 30 through 95.
    pub fn validate(self) -> Result<(), BrowserError> {
        if let Self::Jpeg { quality } = self
            && !(30..=95).contains(&quality)
        {
            return Err(BrowserError::PolicyDenied("JPEG quality must be between 30 and 95".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScreenshotMode {
    Inline,
    File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ScreenshotRequest {
    pub format: ScreenshotFormat,
    pub mode: Option<ScreenshotMode>,
    pub annotate: bool,
    pub max_bytes: usize,
}

impl Default for ScreenshotRequest {
    fn default() -> Self {
        Self {
            format: ScreenshotFormat::default(),
            mode: None,
            annotate: false,
            max_bytes: 524_288,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "ScreenshotWire")]
pub struct ScreenshotArtifact {
    pub format: ScreenshotFormat,
    pub mime_type: String,
    pub width: u32,
    pub height: u32,
    #[serde(with = "base64_bytes")]
    #[schemars(with = "String")]
    pub image_bytes: Vec<u8>,
    pub blake3_hex: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ScreenshotWire {
    format: ScreenshotFormat,
    mime_type: String,
    width: u32,
    height: u32,
    #[serde(with = "base64_bytes")]
    #[schemars(with = "String")]
    image_bytes: Vec<u8>,
    blake3_hex: String,
}

impl TryFrom<ScreenshotWire> for ScreenshotArtifact {
    type Error = BrowserError;

    fn try_from(wire: ScreenshotWire) -> Result<Self, BrowserError> {
        let image = Self::decode(wire.format, wire.image_bytes, MAX_IMAGE_BYTES)?;
        if image.mime_type == wire.mime_type
            && image.width == wire.width
            && image.height == wire.height
            && image.blake3_hex == wire.blake3_hex
        {
            Ok(image)
        } else {
            Err(BrowserError::Protocol("screenshot metadata does not match its bytes".into()))
        }
    }
}

impl ScreenshotArtifact {
    /// # Errors
    /// Rejects excessive dimensions, compressed or decoded payload size, and invalid images.
    pub fn decode(format: ScreenshotFormat, image_bytes: Vec<u8>, max_bytes: usize) -> Result<Self, BrowserError> {
        format.validate()?;
        if image_bytes.len() > max_bytes.min(MAX_IMAGE_BYTES) {
            return Err(BrowserError::PayloadTooLarge);
        }
        let (width, height) = match format {
            ScreenshotFormat::Jpeg { .. } => decode_jpeg(&image_bytes)?,
            ScreenshotFormat::Png => decode_png(&image_bytes)?,
        };
        Ok(Self {
            format,
            mime_type: format.mime_type().into(),
            width,
            height,
            blake3_hex: blake3::hash(&image_bytes).to_hex().to_string(),
            image_bytes,
        })
    }
}

fn check_dimensions(width: u32, height: u32) -> Result<(), BrowserError> {
    if !(1..=8192).contains(&width) || !(1..=8192).contains(&height) {
        return Err(BrowserError::PayloadTooLarge);
    }
    Ok(())
}

fn invalid_image() -> BrowserError {
    BrowserError::Protocol("invalid screenshot image".into())
}

fn decode_jpeg(bytes: &[u8]) -> Result<(u32, u32), BrowserError> {
    if !bytes.starts_with(&[0xff, 0xd8]) || !bytes.ends_with(&[0xff, 0xd9]) {
        return Err(invalid_image());
    }
    let mut decoder = jpeg_decoder::Decoder::new(bytes);
    decoder.set_max_decoding_buffer_size(MAX_DECODED_BYTES);
    decoder.read_info().map_err(|_| invalid_image())?;
    let info = decoder.info().ok_or_else(invalid_image)?;
    let (width, height) = (u32::from(info.width), u32::from(info.height));
    check_dimensions(width, height)?;
    let pixel_bytes = usize::from(info.width) * usize::from(info.height) * info.pixel_format.pixel_bytes();
    if pixel_bytes > MAX_DECODED_BYTES {
        return Err(BrowserError::PayloadTooLarge);
    }
    let pixels = decoder.decode().map_err(|_| invalid_image())?;
    if pixels.len() != pixel_bytes {
        return Err(invalid_image());
    }
    Ok((width, height))
}

fn decode_png(bytes: &[u8]) -> Result<(u32, u32), BrowserError> {
    let decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    let mut reader = decoder.read_info().map_err(|_| invalid_image())?;
    let (width, height) = reader.info().size();
    check_dimensions(width, height)?;
    let output_size = reader
        .output_buffer_size()
        .filter(|size| *size <= MAX_DECODED_BYTES)
        .ok_or(BrowserError::PayloadTooLarge)?;
    reader.next_frame(&mut vec![0; output_size]).map_err(|_| invalid_image())?;
    reader.finish().map_err(|_| invalid_image())?;
    Ok((width, height))
}

mod base64_bytes {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        if encoded.len() > super::MAX_IMAGE_BYTES.div_ceil(3) * 4 {
            return Err(D::Error::custom("screenshot exceeds its size limit"));
        }
        STANDARD.decode(encoded).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    #[test]
    fn validates_screenshot_payloads_and_wire_metadata() {
        let samples = [
            (
                ScreenshotFormat::Png,
                "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4//8/AAX+Av4N70a4AAAAAElFTkSuQmCC",
            ),
            (
                ScreenshotFormat::default(),
                "/9j/4AAQSkZJRgABAQAASABIAAD/4QBMRXhpZgAATU0AKgAAAAgAAYdpAAQAAAABAAAAGgAAAAAAA6ABAAMAAAABAAEAAKACAAQAAAABAAAAAaADAAQAAAABAAAAAQAAAAD/7QA4UGhvdG9zaG9wIDMuMAA4QklNBAQAAAAAAAA4QklNBCUAAAAAABDUHYzZjwCyBOmACZjs+EJ+/8AAEQgAAQABAwEiAAIRAQMRAf/EAB8AAAEFAQEBAQEBAAAAAAAAAAABAgMEBQYHCAkKC//EALUQAAIBAwMCBAMFBQQEAAABfQECAwAEEQUSITFBBhNRYQcicRQygZGhCCNCscEVUtHwJDNicoIJChYXGBkaJSYnKCkqNDU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6g4SFhoeIiYqSk5SVlpeYmZqio6Slpqeoqaqys7S1tre4ubrCw8TFxsfIycrS09TV1tfY2drh4uPk5ebn6Onq8fLz9PX29/j5+v/EAB8BAAMBAQEBAQEBAQEAAAAAAAABAgMEBQYHCAkKC//EALURAAIBAgQEAwQHBQQEAAECdwABAgMRBAUhMQYSQVEHYXETIjKBCBRCkaGxwQkjM1LwFWJy0QoWJDThJfEXGBkaJicoKSo1Njc4OTpDREVGR0hJSlNUVVZXWFlaY2RlZmdoaWpzdHV2d3h5eoKDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uLj5OXm5+jp6vLz9PX29/j5+v/bAEMAAgICAgICAwICAwUDAwMFBgUFBQUGCAYGBgYGCAoICAgICAgKCgoKCgoKCgwMDAwMDA4ODg4ODw8PDw8PDw8PD//bAEMBAgICBAQEBwQEBxALCQsQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEP/dAAQAAf/aAAwDAQACEQMRAD8A/fyiiigD/9k=",
            ),
        ];
        for (format, sample) in samples {
            let bytes = STANDARD.decode(sample).unwrap();
            let image = ScreenshotArtifact::decode(format, bytes.clone(), MAX_IMAGE_BYTES).unwrap();
            assert_eq!((image.width, image.height), (1, 1));
            let mut wire = serde_json::to_value(image).unwrap();
            assert!(serde_json::from_value::<ScreenshotArtifact>(wire.clone()).is_ok());
            wire["blake3_hex"] = serde_json::json!("changed");
            assert!(serde_json::from_value::<ScreenshotArtifact>(wire).is_err());
            assert!(ScreenshotArtifact::decode(format, bytes[..bytes.len() - 2].to_vec(), MAX_IMAGE_BYTES).is_err());
            assert!(ScreenshotArtifact::decode(format, bytes, 1).is_err());
        }
    }
}
