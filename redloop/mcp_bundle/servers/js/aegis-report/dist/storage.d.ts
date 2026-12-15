export declare function getReportRoot(): string;
export declare function saveReport(findingId: string, markdown: string, pdfPath?: string): Promise<{
    saved_path: string;
    pdf_path?: string;
}>;
export declare function sanitizeSegment(value: string): string;
export declare function assertInside(root: string, target: string): void;
//# sourceMappingURL=storage.d.ts.map