export interface ParsedDeviceInfo {
  deviceName: string;
  browser: string;
  os: string;
}

function detectBrowser(ua: string): string {
  if (/Edg\//i.test(ua)) return "Microsoft Edge";
  if (/OPR\/|Opera/i.test(ua)) return "Opera";
  if (/Firefox\//i.test(ua)) return "Firefox";
  if (/Chrome\/|CriOS\//i.test(ua) && !/Edg\//i.test(ua)) return "Chrome";
  if (/Safari\//i.test(ua) && !/Chrome\/|Chromium\//i.test(ua)) return "Safari";
  return "Web Browser";
}

function detectOs(ua: string): string {
  if (/Windows NT/i.test(ua)) return "Windows";
  if (/iPhone|iPad|iPod/i.test(ua)) return "iOS";
  if (/Android/i.test(ua)) return "Android";
  if (/Mac OS X|Macintosh/i.test(ua)) return "macOS";
  if (/CrOS/i.test(ua)) return "ChromeOS";
  if (/Linux/i.test(ua)) return "Linux";
  return "Unknown OS";
}

function detectDeviceName(ua: string): string {
  if (/iPad|Tablet/i.test(ua) || (/Android/i.test(ua) && !/Mobile/i.test(ua))) {
    return "Tablet";
  }
  if (/iPhone|iPod|Mobile|Android/i.test(ua)) {
    return "Mobile Phone";
  }
  return "Desktop / Laptop";
}

export function parseUserAgent(userAgent: string | null): ParsedDeviceInfo {
  const ua = (userAgent || "").trim();
  if (!ua) {
    return {
      deviceName: "Browser Device",
      browser: "Web Browser",
      os: "Unknown OS",
    };
  }
  return {
    deviceName: detectDeviceName(ua),
    browser: detectBrowser(ua),
    os: detectOs(ua),
  };
}
