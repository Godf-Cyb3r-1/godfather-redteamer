import type { PdfStyle } from "./types.js";
export declare function renderPdf(markdown: string, style?: PdfStyle, findingId?: string): Promise<{
    pdf_path: string;
    pages: number;
    bytes: number;
    style: PdfStyle;
}>;
//# sourceMappingURL=pdf.d.ts.map