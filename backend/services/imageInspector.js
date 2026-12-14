/**
 * Product Image Validator & Metadata Inspector
 * Validates binary magic bytes, file size, image dimensions, and editing software markers.
 * Explicitly avoids claiming definitive counterfeit detection from image analysis alone.
 */
const MAX_IMAGE_BYTES = 3 * 1024 * 1024; // 3 MB

function detectImageFormatAndDimensions(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 16) {
    return null;
  }

  // PNG: 89 50 4E 47 0D 0A 1A 0A, width/height at bytes 16..23
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47 && buf.length >= 24) {
    return {
      format: 'PNG',
      width: buf.readUInt32BE(16),
      height: buf.readUInt32BE(20)
    };
  }

  // GIF: GIF87a or GIF89a
  if (buf.slice(0, 3).toString('ascii') === 'GIF' && buf.length >= 10) {
    return {
      format: 'GIF',
      width: buf.readUInt16LE(6),
      height: buf.readUInt16LE(8)
    };
  }

  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    let offset = 2;
    while (offset + 9 < buf.length) {
      if (buf[offset] !== 0xff) {
        offset += 1;
        continue;
      }
      const marker = buf[offset + 1];
      if (marker === 0xc0 || marker === 0xc2) {
        const height = buf.readUInt16BE(offset + 5);
        const width = buf.readUInt16BE(offset + 7);
        return { format: 'JPEG', width, height };
      }
      const blockLen = buf.readUInt16BE(offset + 2);
      if (blockLen < 2) break;
      offset += 2 + blockLen;
    }
    return { format: 'JPEG', width: null, height: null };
  }

  // WEBP: RIFF....WEBP
  if (buf.slice(0, 4).toString('ascii') === 'RIFF' && buf.slice(8, 12).toString('ascii') === 'WEBP') {
    let width = null;
    let height = null;
    if (buf.slice(12, 16).toString('ascii') === 'VP8X' && buf.length >= 30) {
      width = 1 + (buf[24] | (buf[25] << 8) | (buf[26] << 16));
      height = 1 + (buf[27] | (buf[28] << 8) | (buf[29] << 16));
    }
    return { format: 'WEBP', width, height };
  }

  return null;
}

function inspectProductImage(imageInput) {
  if (!imageInput || !imageInput.dataUrl) {
    return { provided: false, valid: true, findings: [], notes: [] };
  }

  const rawDataUrl = String(imageInput.dataUrl || '');
  const match = /^data:(image\/(?:png|jpeg|jpg|webp|gif));base64,([A-Za-z0-9+/=]+)$/i.exec(rawDataUrl);
  if (!match) {
    return {
      provided: true,
      valid: false,
      error: 'Invalid product image format. Upload a PNG, JPEG, WebP, or GIF image.'
    };
  }

  const buf = Buffer.from(match[2], 'base64');
  if (buf.length === 0 || buf.length > MAX_IMAGE_BYTES) {
    return {
      provided: true,
      valid: false,
      error: 'Product image size must be between 1 byte and 3 MB.'
    };
  }

  const headerInfo = detectImageFormatAndDimensions(buf);
  if (!headerInfo) {
    return {
      provided: true,
      valid: false,
      error: 'Uploaded file failed binary image signature validation.'
    };
  }

  const findings = [];
  const notes = [];
  const sizeKb = Math.round(buf.length / 1024);

  if (headerInfo.width && headerInfo.height) {
    notes.push(`Validated ${headerInfo.format} image (${headerInfo.width}×${headerInfo.height}px, ${sizeKb} KB).`);
    if (headerInfo.width < 220 || headerInfo.height < 220) {
      findings.push({
        severity: 'medium',
        title: 'Very low-resolution product image',
        explanation: `Image dimensions are ${headerInfo.width}×${headerInfo.height}px. Heavily downscaled thumbnails make it harder to inspect packaging logos, batch prints, and security seals.`
      });
    }
  } else {
    notes.push(`Validated ${headerInfo.format} image (${sizeKb} KB).`);
  }

  // Scan first 48KB ASCII strings for common graphic editor signatures
  const headerAscii = buf.slice(0, 48000).toString('latin1');
  const editorsFound = ['Adobe Photoshop', 'Canva', 'GIMP', 'Figma', 'Photopea'].filter((tool) =>
    headerAscii.includes(tool)
  );
  if (editorsFound.length > 0) {
    findings.push({
      severity: 'low',
      title: `Image metadata references editing software (${editorsFound.join(', ')})`,
      explanation: 'Marketing photos are often edited, so this is not proof of fraud — however, if this was presented as a live camera photo of a physical item, inspect closely for altered labels or serial stickers.'
    });
  }

  return {
    provided: true,
    valid: true,
    format: headerInfo.format,
    width: headerInfo.width,
    height: headerInfo.height,
    sizeKb,
    findings,
    notes,
    limitationNote:
      'Visual metadata inspection checks image file integrity, resolution, and editing software markers. Automated image checks cannot definitively confirm whether a physical product is genuine or counterfeit.'
  };
}

module.exports = {
  MAX_IMAGE_BYTES,
  detectImageFormatAndDimensions,
  inspectProductImage
};
