const ALLOWED_RASTER_MIMES = new Set([
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/gif",
]);

const BASE64_PATTERN = /^[A-Za-z0-9+/=\s]+$/;
const MAX_ICON_BASE64_LEN = 262_144;

/**
 * Strictly validates an Aegis embedded raster icon before rendering it as a `data:` URI.
 * SVG (`image/svg+xml`), oversized payloads, and malformed strings are rejected to block XSS/bloat.
 */
export function buildSafeIconDataUrl(
  icon: string | null | undefined,
  mime: string | null | undefined
): string | null {
  if (!icon || !mime) {
    return null;
  }
  const normalizedMime = mime.trim().toLowerCase();
  if (!ALLOWED_RASTER_MIMES.has(normalizedMime)) {
    return null;
  }
  const compact = icon.replace(/\s+/g, "");
  if (
    compact.length < 8 ||
    compact.length > MAX_ICON_BASE64_LEN ||
    !BASE64_PATTERN.test(compact)
  ) {
    return null;
  }
  return `data:${normalizedMime};base64,${compact}`;
}

const MUTED_MONOGRAM_CLASSES = [
  "fk-mono-0",
  "fk-mono-1",
  "fk-mono-2",
  "fk-mono-3",
  "fk-mono-4",
  "fk-mono-5",
] as const;

export function getMonogramAvatar(
  issuer: string,
  name: string
): {
  letter: string;
  swatchClass: string;
} {
  const source = (issuer || name || "?").trim();
  const firstChar = Array.from(source)[0] ?? "?";
  const letter = /[a-z]/i.test(firstChar)
    ? firstChar.toUpperCase()
    : firstChar;

  let hash = 0;
  for (let i = 0; i < source.length; i++) {
    hash = (hash * 31 + source.charCodeAt(i)) >>> 0;
  }
  const swatchClass =
    MUTED_MONOGRAM_CLASSES[hash % MUTED_MONOGRAM_CLASSES.length];
  return { letter, swatchClass };
}
