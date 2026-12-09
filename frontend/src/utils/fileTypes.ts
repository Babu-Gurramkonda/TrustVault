export type FileCategory =
  | "pdf"
  | "word"
  | "spreadsheet"
  | "presentation"
  | "text"
  | "image"
  | "other";

export interface FileTypeMeta {
  category: FileCategory;
  label: string;
  extension: string;
  accentColor: string;
}

export const MAX_UPLOAD_BYTES = 25 * 1024 * 1024;

export const ALLOWED_EXTENSIONS_BY_CATEGORY: Record<Exclude<FileCategory, "other">, readonly string[]> = {
  pdf: [".pdf"],
  word: [".doc", ".docx", ".odt", ".rtf"],
  text: [".txt", ".md"],
  spreadsheet: [".xls", ".xlsx", ".csv", ".ods"],
  presentation: [".ppt", ".pptx", ".odp"],
  image: [".jpg", ".jpeg", ".png", ".webp"],
};

export const ALLOWED_FILE_EXTENSIONS: string[] = Object.values(ALLOWED_EXTENSIONS_BY_CATEGORY).flat();

export const ACCEPT_FILE_TYPES_ATTR = [
  ...ALLOWED_FILE_EXTENSIONS,
  "application/pdf",
  "application/msword",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  "application/vnd.oasis.opendocument.text",
  "application/rtf",
  "text/plain",
  "text/markdown",
  "application/vnd.ms-excel",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  "text/csv",
  "application/vnd.oasis.opendocument.spreadsheet",
  "application/vnd.ms-powerpoint",
  "application/vnd.openxmlformats-officedocument.presentationml.presentation",
  "application/vnd.oasis.opendocument.presentation",
  "image/jpeg",
  "image/png",
  "image/webp",
].join(",");

const CONTENT_TYPE_TO_CATEGORY: Record<string, FileCategory> = {
  "application/pdf": "pdf",
  "application/msword": "word",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "word",
  "application/vnd.oasis.opendocument.text": "word",
  "application/rtf": "word",
  "text/plain": "text",
  "text/markdown": "text",
  "application/vnd.ms-excel": "spreadsheet",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "spreadsheet",
  "text/csv": "spreadsheet",
  "application/vnd.oasis.opendocument.spreadsheet": "spreadsheet",
  "application/vnd.ms-powerpoint": "presentation",
  "application/vnd.openxmlformats-officedocument.presentationml.presentation": "presentation",
  "application/vnd.oasis.opendocument.presentation": "presentation",
  "image/jpeg": "image",
  "image/png": "image",
  "image/webp": "image",
};

const CATEGORY_DISPLAY: Record<FileCategory, { label: string; accentColor: string }> = {
  pdf: { label: "PDF", accentColor: "#f87171" },
  word: { label: "Word", accentColor: "#60a5fa" },
  spreadsheet: { label: "Spreadsheet", accentColor: "#34d399" },
  presentation: { label: "Presentation", accentColor: "#fbbf24" },
  text: { label: "Text", accentColor: "#5eead4" },
  image: { label: "Image", accentColor: "#c4b5fd" },
  other: { label: "File", accentColor: "#94a3b8" },
};

export function getFileExtension(filename: string): string {
  const dot = filename.lastIndexOf(".");
  if (dot <= 0 || dot === filename.length - 1) return "";
  return filename.slice(dot).toLowerCase();
}

export function classifyFileType(filename: string, contentType?: string): FileTypeMeta {
  const ext = getFileExtension(filename);
  let category: FileCategory = "other";

  for (const [cat, exts] of Object.entries(ALLOWED_EXTENSIONS_BY_CATEGORY)) {
    if ((exts as readonly string[]).includes(ext)) {
      category = cat as FileCategory;
      break;
    }
  }
  if (category === "other" && contentType && CONTENT_TYPE_TO_CATEGORY[contentType]) {
    category = CONTENT_TYPE_TO_CATEGORY[contentType];
  }

  return {
    category,
    label: CATEGORY_DISPLAY[category].label,
    extension: ext ? ext.slice(1).toUpperCase() : "FILE",
    accentColor: CATEGORY_DISPLAY[category].accentColor,
  };
}

export function validateClientUploadFile(file: File): string | null {
  const ext = getFileExtension(file.name);
  if (!ext || !ALLOWED_FILE_EXTENSIONS.includes(ext)) {
    return `Unsupported file extension (${ext || "none"}). Allowed: ${ALLOWED_FILE_EXTENSIONS.join(", ")}`;
  }
  if (file.size === 0) {
    return "File is empty (0 bytes).";
  }
  if (file.size > MAX_UPLOAD_BYTES) {
    return "File exceeds the 25 MB upload size limit.";
  }
  return null;
}
