export declare const MIN_ZOOM: number;
export declare const MAX_ZOOM: number;
export declare const ZOOM_STEP: number;

export interface GraphExportNode {
  id: string;
  kind: string;
  label: string;
  connected?: boolean;
  lastEvent?: { kind: string; seq: number } | null;
  summary?: { roundIndex: number | null; stopReason: string | null } | null;
}
export interface GraphExportEdge {
  key?: string;
  source: string;
  target: string;
  relation: string;
}
export interface GraphExportLayout {
  positions: Map<string, { x: number; y: number }>;
  width: number;
  height: number;
  columns?: readonly { x: number; kind: string; depth: number; label: string }[];
}

export declare function clampZoom(value: unknown): number;
export declare function stepZoom(zoom: number, direction: 1 | -1): number;
export declare function wheelZoom(zoom: number, deltaY: number): number;
export declare function fitZoom(
  containerWidth: number,
  containerHeight: number,
  layoutWidth: number,
  layoutHeight: number,
): number;
export declare function exportFileName(runId: unknown, extension: "svg" | "png"): string;
export declare function escapeXml(value: unknown): string;
export declare function fitText(text: unknown, maxUnits: number): string;
export declare function wrapText(text: unknown, maxUnits: number, maxLines: number): string[];
export declare function buildGraphSvg(
  runId: string,
  nodes: readonly GraphExportNode[],
  edges: readonly GraphExportEdge[],
  layout: GraphExportLayout,
  options?: { background?: string },
): { svg: string; width: number; height: number };
export declare function pngRenderScale(width: number, height: number): number;
export declare function downloadBlob(blob: Blob, fileName: string): void;
export declare function downloadSvg(fileName: string, svg: string): void;
export declare function downloadPng(fileName: string, svg: string, width: number, height: number): Promise<void>;
