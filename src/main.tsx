import jsQR from 'jsqr';

interface QrScanResult {
  raw: string;
  refCode: string;
  sponsorName: string;
}

declare global {
  interface Window {
    __openQrScanner?: (onDetected: (result: QrScanResult) => void) => void;
    __parseQrRefPayload?: (raw: string) => QrScanResult | null;
  }
}

function parseQrRefPayload(raw: string): QrScanResult | null {
  const text = String(raw || '').trim();
  if (!text) return null;

  // 1. Try URL query params or hash params (?ref=...&n=... or #ref=...&n=...)
  try {
    const u = new URL(text);
    const searchRef = (u.searchParams.get('ref') || '').trim().toUpperCase();
    const hashParams = new URLSearchParams(u.hash.replace(/^#/, ''));
    const hashRef = (hashParams.get('ref') || '').trim().toUpperCase();
    const refCode = searchRef || hashRef;
    if (/^GTTN-\d{6}$/.test(refCode)) {
      const sponsorName = (
        u.searchParams.get('n') ||
        hashParams.get('n') ||
        ''
      ).trim();
      return { raw: text, refCode, sponsorName };
    }
  } catch {
    // Not a full URL; fall through to text pattern matching
  }

  // 2. Fallback: extract GTTN-XXXXXX and optional "Người giới thiệu: ..."
  const codeMatch = text.toUpperCase().match(/GTTN-\d{6}/);
  if (codeMatch) {
    const nameMatch = text.match(/Người giới thiệu:\s*([^\n\r]+)/i);
    return {
      raw: text,
      refCode: codeMatch[0],
      sponsorName: nameMatch ? nameMatch[1].trim() : '',
    };
  }

  return null;
}

function decodeImageFile(file: File): Promise<string | null> {
  return new Promise((resolve) => {
    const img = new Image();
    const objUrl = URL.createObjectURL(file);
    img.onload = () => {
      try {
        const canvas = document.createElement('canvas');
        const maxDim = 1200;
        const scale = Math.min(1, maxDim / Math.max(img.width, img.height, 1));
        canvas.width = Math.max(1, Math.round(img.width * scale));
        canvas.height = Math.max(1, Math.round(img.height * scale));
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          URL.revokeObjectURL(objUrl);
          resolve(null);
          return;
        }
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const code = jsQR(imageData.data, imageData.width, imageData.height);
        URL.revokeObjectURL(objUrl);
        resolve(code ? code.data : null);
      } catch {
        URL.revokeObjectURL(objUrl);
        resolve(null);
      }
    };
    img.onerror = () => {
      URL.revokeObjectURL(objUrl);
      resolve(null);
    };
    img.src = objUrl;
  });
}

function openQrScanner(onDetected: (result: QrScanResult) => void): void {
  const modal = document.createElement('div');
  modal.className = 'modal';

  const card = document.createElement('div');
  card.className = 'card';
  card.setAttribute('role', 'dialog');
  card.setAttribute('aria-modal', 'true');
  card.style.width = 'min(480px, 95vw)';

  const header = document.createElement('div');
  header.className = 'row';
  header.style.justifyContent = 'space-between';
  header.style.marginBottom = '10px';

  const title = document.createElement('h3');
  title.style.margin = '0';
  title.textContent = '📷 Quét mã QR giới thiệu';

  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.className = 'btn sm';
  closeBtn.textContent = 'Đóng';

  header.append(title, closeBtn);

  const hint = document.createElement('p');
  hint.className = 'sub';
  hint.style.marginTop = '0';
  hint.textContent =
    'Đưa camera vào mã QR giới thiệu của thành viên, hoặc chọn ảnh mã QR có sẵn trên máy để mở phiếu nhập thông tin cấp mã.';

  const videoWrap = document.createElement('div');
  videoWrap.style.position = 'relative';
  videoWrap.style.borderRadius = '14px';
  videoWrap.style.overflow = 'hidden';
  videoWrap.style.background = '#0b1410';
  videoWrap.style.minHeight = '240px';
  videoWrap.style.display = 'grid';
  videoWrap.style.placeItems = 'center';

  const video = document.createElement('video');
  video.playsInline = true;
  video.muted = true;
  video.style.width = '100%';
  video.style.maxHeight = '320px';
  video.style.objectFit = 'cover';
  video.style.display = 'block';

  const statusText = document.createElement('div');
  statusText.className = 'sub';
  statusText.style.marginTop = '8px';
  statusText.style.fontWeight = '600';
  statusText.textContent = 'Đang khởi động camera…';

  videoWrap.appendChild(video);

  const actions = document.createElement('div');
  actions.className = 'row';
  actions.style.marginTop = '12px';

  const uploadLabel = document.createElement('label');
  uploadLabel.className = 'btn pri';
  uploadLabel.style.margin = '0';
  uploadLabel.style.display = 'inline-flex';
  uploadLabel.style.alignItems = 'center';
  uploadLabel.style.cursor = 'pointer';
  uploadLabel.textContent = '🖼 Chọn ảnh mã QR từ máy';

  const fileInput = document.createElement('input');
  fileInput.type = 'file';
  fileInput.accept = 'image/*';
  fileInput.style.display = 'none';
  uploadLabel.appendChild(fileInput);

  actions.append(uploadLabel);
  card.append(header, hint, videoWrap, statusText, actions);
  modal.appendChild(card);
  document.body.appendChild(modal);

  let stream: MediaStream | null = null;
  let rafId = 0;
  let closed = false;
  const scanCanvas = document.createElement('canvas');
  const scanCtx = scanCanvas.getContext('2d', { willReadFrequently: true });

  const cleanup = () => {
    if (closed) return;
    closed = true;
    if (rafId) cancelAnimationFrame(rafId);
    if (stream) {
      stream.getTracks().forEach((t) => t.stop());
      stream = null;
    }
    modal.remove();
  };

  const handleDecodedText = (raw: string) => {
    const parsed = parseQrRefPayload(raw);
    if (!parsed) {
      statusText.style.color = 'var(--bad)';
      statusText.textContent =
        'Mã QR không chứa mã thành viên giới thiệu hợp lệ (GTTN-xxxxxx).';
      return false;
    }
    cleanup();
    onDetected(parsed);
    return true;
  };

  closeBtn.onclick = cleanup;
  modal.onclick = (e) => {
    if (e.target === modal) cleanup();
  };

  fileInput.onchange = async () => {
    const file = fileInput.files?.[0];
    fileInput.value = '';
    if (!file) return;
    statusText.style.color = 'var(--muted)';
    statusText.textContent = 'Đang đọc mã QR từ ảnh…';
    const raw = await decodeImageFile(file);
    if (!raw) {
      statusText.style.color = 'var(--bad)';
      statusText.textContent =
        'Không tìm thấy mã QR rõ nét trong ảnh. Hãy thử ảnh rõ hơn.';
      return;
    }
    handleDecodedText(raw);
  };

  const scanFrame = () => {
    if (closed) return;
    if (video.readyState === video.HAVE_ENOUGH_DATA && scanCtx) {
      scanCanvas.width = video.videoWidth;
      scanCanvas.height = video.videoHeight;
      scanCtx.drawImage(video, 0, 0, scanCanvas.width, scanCanvas.height);
      const imgData = scanCtx.getImageData(
        0,
        0,
        scanCanvas.width,
        scanCanvas.height
      );
      const found = jsQR(imgData.data, imgData.width, imgData.height, {
        inversionAttempts: 'dontInvert',
      });
      if (found && found.data) {
        if (handleDecodedText(found.data)) return;
      }
    }
    rafId = requestAnimationFrame(scanFrame);
  };

  if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
    navigator.mediaDevices
      .getUserMedia({ video: { facingMode: 'environment' } })
      .then((s) => {
        if (closed) {
          s.getTracks().forEach((t) => t.stop());
          return;
        }
        stream = s;
        video.srcObject = s;
        video.play().catch(() => {});
        statusText.textContent = 'Hướng camera vào mã QR để quét tự động…';
        rafId = requestAnimationFrame(scanFrame);
      })
      .catch(() => {
        videoWrap.style.display = 'none';
        statusText.textContent =
          'Không mở được camera trên thiết bị này. Bạn hãy bấm "Chọn ảnh mã QR từ máy" ở bên dưới.';
      });
  } else {
    videoWrap.style.display = 'none';
    statusText.textContent =
      'Trình duyệt không hỗ trợ camera trực tiếp. Bạn hãy bấm "Chọn ảnh mã QR từ máy".';
  }
}

window.__parseQrRefPayload = parseQrRefPayload;
window.__openQrScanner = openQrScanner;
