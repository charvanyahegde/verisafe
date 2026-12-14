/**
 * VeriSafe QR Scanner Wrapper (Camera + Image Upload using html5-qrcode)
 * Handles camera listing, permission errors, repeated scan throttling, and file decoding.
 */
(function (root) {
  'use strict';

  function createQRScanner(options) {
    const onDecoded = options.onDecoded;
    const onError = options.onError;
    const onStatus = options.onStatus;

    let html5QrCode = null;
    let isScanning = false;
    let lastPayload = '';
    let lastDecodedAt = 0;

    function isLibraryReady() {
      return typeof root.Html5Qrcode === 'function';
    }

    async function listCameras() {
      if (!isLibraryReady()) {
        return { cameras: [], error: 'QR scanner library failed to load.' };
      }
      if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
        return { cameras: [], error: 'Camera API is unavailable in this browser or context (HTTPS or localhost required).' };
      }
      try {
        const devices = await root.Html5Qrcode.getCameras();
        return { cameras: devices || [], error: null };
      } catch (err) {
        return { cameras: [], error: formatCameraError(err) };
      }
    }

    function formatCameraError(err) {
      const msg = (err && (err.message || err.name || String(err))) || '';
      if (/NotAllowedError|Permission/i.test(msg)) {
        return 'Camera permission was denied. Allow camera access in your browser settings or upload a QR image instead.';
      }
      if (/NotFoundError|DevicesNotFound|no camera/i.test(msg)) {
        return 'No camera was detected on this device. You can upload a QR image or paste a URL manually.';
      }
      if (/NotReadableError|TrackStartError/i.test(msg)) {
        return 'Your camera appears to be in use by another application. Close other camera apps and try again.';
      }
      return 'Unable to access camera. Check permissions or use the Upload Image / Manual URL tabs.';
    }

    async function startCamera(cameraId) {
      if (!isLibraryReady()) {
        onError('QR scanner library is unavailable.');
        return false;
      }
      if (isScanning) {
        await stopCamera();
      }

      try {
        html5QrCode = new root.Html5Qrcode('qr-reader');
        const config = { fps: 10, qrbox: { width: 230, height: 230 } };
        const cameraConfig = cameraId ? { deviceId: { exact: cameraId } } : { facingMode: 'environment' };

        await html5QrCode.start(
          cameraConfig,
          config,
          (decodedText) => {
            const now = Date.now();
            // Prevent repeated identical scans from flooding history/UI
            if (decodedText === lastPayload && now - lastDecodedAt < 2500) {
              return;
            }
            lastPayload = decodedText;
            lastDecodedAt = now;
            if (typeof onDecoded === 'function') {
              onDecoded(decodedText, 'camera');
            }
          },
          () => {
            // Frame had no QR code; ignore quietly
          }
        );

        isScanning = true;
        if (typeof onStatus === 'function') onStatus(true);
        return true;
      } catch (err) {
        isScanning = false;
        if (typeof onStatus === 'function') onStatus(false);
        onError(formatCameraError(err));
        return false;
      }
    }

    async function stopCamera() {
      if (html5QrCode && isScanning) {
        try {
          await html5QrCode.stop();
          await html5QrCode.clear();
        } catch (err) {
          // Ignore cleanup errors if already stopped
        }
      }
      isScanning = false;
      if (typeof onStatus === 'function') onStatus(false);
    }

    async function scanImageFile(file) {
      if (!file) return;
      if (!isLibraryReady()) {
        onError('QR image decoder library is unavailable.');
        return;
      }
      if (!file.type || !file.type.startsWith('image/')) {
        onError('Unsupported file format. Please upload a PNG, JPG, or WebP image.');
        return;
      }

      // Stop live camera first if active so Html5Qrcode instances do not conflict
      if (isScanning) {
        await stopCamera();
      }

      try {
        const fileScanner = new root.Html5Qrcode('qr-file-decoder');
        const decodedText = await fileScanner.scanFile(file, true);
        try {
          fileScanner.clear();
        } catch (e) {}

        if (typeof onDecoded === 'function') {
          onDecoded(decodedText, 'image');
        }
      } catch (err) {
        onError('Could not read a valid QR code from that image. Ensure the QR code is clear, well-lit, and uncropped.');
      }
    }

    return {
      listCameras,
      startCamera,
      stopCamera,
      scanImageFile,
      isScanning: () => isScanning
    };
  }

  root.VeriSafeQRScanner = { createQRScanner };
}(typeof globalThis !== 'undefined' ? globalThis : this));
