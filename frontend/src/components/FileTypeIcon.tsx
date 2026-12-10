import {
  File,
  FileCode2,
  FileImage,
  FileSpreadsheet,
  FileText,
  Presentation,
} from "lucide-react";
import { classifyFileType } from "../utils/fileTypes";

export function FileTypeIcon({
  filename,
  contentType,
  size = 18,
}: {
  filename: string;
  contentType?: string;
  size?: number;
}) {
  const meta = classifyFileType(filename, contentType);
  const props = {
    size,
    color: `var(--filetype-${meta.category})`,
    "aria-label": `${meta.label} file`,
  };

  if (meta.category === "pdf") return <FileText {...props} />;
  if (meta.category === "word") return <FileText {...props} />;
  if (meta.category === "spreadsheet") return <FileSpreadsheet {...props} />;
  if (meta.category === "presentation") return <Presentation {...props} />;
  if (meta.category === "text") return <FileCode2 {...props} />;
  if (meta.category === "image") return <FileImage {...props} />;
  return <File {...props} />;
}
