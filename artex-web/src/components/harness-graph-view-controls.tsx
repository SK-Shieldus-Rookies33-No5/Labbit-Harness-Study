"use client";

/*
 * Zoom and image export shared by the archive and live intent graphs. The math and the SVG
 * serializer live in lib/harness-read/graph-export.mjs; this file only wires them to React.
 */

import * as React from "react";

import { DownloadIcon, MaximizeIcon, MinusIcon, PlusIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  buildGraphSvg,
  downloadPng,
  downloadSvg,
  exportFileName,
  fitZoom,
  type GraphExportEdge,
  type GraphExportLayout,
  type GraphExportNode,
  stepZoom,
  wheelZoom,
} from "@/lib/harness-read/graph-export.mjs";

export interface GraphView {
  viewportRef: React.RefObject<HTMLElement | null>;
  zoom: number;
  zoomIn: () => void;
  zoomOut: () => void;
  reset: () => void;
  fit: () => void;
  exportSvg: () => void;
  exportPng: () => void;
  exporting: boolean;
  exportError: string | null;
  canExport: boolean;
}

export function useGraphView({
  runId,
  nodes,
  edges,
  layout,
}: {
  runId: string;
  nodes: readonly GraphExportNode[];
  edges: readonly GraphExportEdge[];
  layout: GraphExportLayout;
}): GraphView {
  const viewportRef = React.useRef<HTMLElement | null>(null);
  const [zoom, setZoom] = React.useState(1);
  const [exporting, setExporting] = React.useState(false);
  const [exportError, setExportError] = React.useState<string | null>(null);
  const zoomRef = React.useRef(zoom);
  // Viewport point (relative to the scroll box) that should stay under the cursor after a wheel zoom.
  const anchorRef = React.useRef<{ x: number; y: number; previous: number } | null>(null);

  React.useEffect(() => {
    zoomRef.current = zoom;
  }, [zoom]);

  React.useEffect(() => {
    const element = viewportRef.current;
    if (!element) return;
    const onWheel = (event: WheelEvent) => {
      // Plain wheel keeps scrolling the graph; only Ctrl/Meta + wheel zooms.
      if (!event.ctrlKey && !event.metaKey) return;
      event.preventDefault();
      const rect = element.getBoundingClientRect();
      anchorRef.current = { x: event.clientX - rect.left, y: event.clientY - rect.top, previous: zoomRef.current };
      setZoom((current) => wheelZoom(current, event.deltaY));
    };
    element.addEventListener("wheel", onWheel, { passive: false });
    return () => element.removeEventListener("wheel", onWheel);
  }, []);

  React.useLayoutEffect(() => {
    const element = viewportRef.current;
    const anchor = anchorRef.current;
    anchorRef.current = null;
    if (!element || !anchor || anchor.previous === zoom) return;
    const ratio = zoom / anchor.previous;
    element.scrollLeft = (element.scrollLeft + anchor.x) * ratio - anchor.x;
    element.scrollTop = (element.scrollTop + anchor.y) * ratio - anchor.y;
  }, [zoom]);

  const fit = React.useCallback(() => {
    const element = viewportRef.current;
    if (!element) return;
    setZoom(fitZoom(element.clientWidth, element.clientHeight, layout.width, layout.height));
  }, [layout.width, layout.height]);

  const exportSvg = React.useCallback(() => {
    try {
      const { svg } = buildGraphSvg(runId, nodes, edges, layout);
      downloadSvg(exportFileName(runId, "svg"), svg);
      setExportError(null);
    } catch {
      setExportError("SVG 이미지를 내보내지 못했습니다.");
    }
  }, [runId, nodes, edges, layout]);

  const exportPng = React.useCallback(() => {
    setExporting(true);
    void (async () => {
      try {
        const { svg, width, height } = buildGraphSvg(runId, nodes, edges, layout);
        await downloadPng(exportFileName(runId, "png"), svg, width, height);
        setExportError(null);
      } catch {
        setExportError("PNG 이미지를 만들지 못했습니다. SVG 내보내기를 이용해 주세요.");
      } finally {
        setExporting(false);
      }
    })();
  }, [runId, nodes, edges, layout]);

  return {
    viewportRef,
    zoom,
    zoomIn: () => setZoom((current) => stepZoom(current, 1)),
    zoomOut: () => setZoom((current) => stepZoom(current, -1)),
    reset: () => setZoom(1),
    fit,
    exportSvg,
    exportPng,
    exporting,
    exportError,
    canExport: nodes.length > 0,
  };
}

export function GraphViewControls({ view }: { view: GraphView }) {
  return (
    <div className="grid gap-1">
      <div className="flex flex-wrap items-center gap-1.5" role="toolbar" aria-label="그래프 보기 도구">
        <Button type="button" size="sm" variant="outline" onClick={view.zoomOut} aria-label="축소">
          <MinusIcon />
        </Button>
        <output className="min-w-12 text-center text-muted-foreground text-xs tabular-nums" aria-live="polite">
          {Math.round(view.zoom * 100)}%
        </output>
        <Button type="button" size="sm" variant="outline" onClick={view.zoomIn} aria-label="확대">
          <PlusIcon />
        </Button>
        <Button type="button" size="sm" variant="outline" onClick={view.reset}>
          100%
        </Button>
        <Button type="button" size="sm" variant="outline" onClick={view.fit}>
          <MaximizeIcon />
          화면 맞춤
        </Button>
        <span className="mx-1 h-5 w-px bg-border" aria-hidden="true" />
        <Button type="button" size="sm" variant="outline" onClick={view.exportSvg} disabled={!view.canExport}>
          <DownloadIcon />
          SVG
        </Button>
        <Button
          type="button"
          size="sm"
          variant="outline"
          onClick={view.exportPng}
          disabled={!view.canExport || view.exporting}
        >
          <DownloadIcon />
          {view.exporting ? "PNG 생성 중…" : "PNG"}
        </Button>
        <small className="text-muted-foreground">Ctrl/⌘ + 휠로 확대·축소</small>
      </div>
      {view.exportError && (
        <p className="text-destructive text-xs" role="alert">
          {view.exportError}
        </p>
      )}
    </div>
  );
}
