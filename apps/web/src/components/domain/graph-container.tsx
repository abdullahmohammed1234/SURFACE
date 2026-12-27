import { useEffect, useRef, useState } from 'react';
import cytoscape from 'cytoscape';
import type { Core, ElementDefinition } from 'cytoscape';
import { Maximize2, Minus, Plus } from 'lucide-react';
import type { GraphNode, GraphSnapshot, VerificationStatus } from '@surface/shared';
import { Button } from '@/components/ui/button';
import { EmptyState } from '@/components/ui/states';
import { cn } from '@/lib/utils';

const KIND_COLOR: Record<string, string> = {
  asset: '#78a7b3',
  service: '#8fb28c',
  identity: '#d9a441',
  software_package: '#9c9484',
  vulnerability: '#e05243',
  role: '#b493d6',
  permission: '#e3c06a',
  application: '#78a7b3',
  database: '#78a7b3',
};

const VERIFICATION_EDGE: Record<VerificationStatus, { color: string; style: 'solid' | 'dashed' | 'dotted' }> = {
  verified: { color: '#82ad80', style: 'solid' },
  inferred: { color: '#78a7b3', style: 'dashed' },
  hypothetical: { color: '#d9a441', style: 'dotted' },
  unverified: { color: '#847d70', style: 'dashed' },
};

export interface GraphContainerProps {
  graph: GraphSnapshot;
  simulated?: boolean;
  className?: string;
  height?: number;
  /** Called when the user selects a node or clicks the empty canvas. */
  onSelect?: (node: GraphNode | null) => void;
}

/**
 * Cytoscape.js graph container. Node color shows entity kind. Edge color and
 * line style show verification: solid sage = verified, dashed blue = inferred,
 * dotted amber = hypothetical, dashed stone = unverified.
 */
export function GraphContainer({ graph, simulated = false, className, height = 380, onSelect }: GraphContainerProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const onSelectRef = useRef(onSelect);
  const nodesById = useRef(new Map<string, GraphNode>());

  useEffect(() => {
    onSelectRef.current = onSelect;
    nodesById.current = new Map(graph.nodes.map((node) => [`${node.kind}:${node.ref.id}`, node]));
  }, [onSelect, graph.nodes]);

  const isEmpty = graph.nodes.length === 0;

  useEffect(() => {
    if (isEmpty || !containerRef.current) return;

    const nodeIds = new Set(graph.nodes.map((n) => `${n.kind}:${n.ref.id}`));
    const nodeElements: ElementDefinition[] = graph.nodes.map((node) => ({
      data: {
        id: `${node.kind}:${node.ref.id}`,
        label: node.label,
        color: KIND_COLOR[node.kind] ?? '#9c9484',
        size: 26 + Math.min(node.findingCount, 4) * 5,
      },
    }));
    const edgeElements: ElementDefinition[] = graph.edges
      .filter((edge) => nodeIds.has(`${edge.from.kind}:${edge.from.id}`) && nodeIds.has(`${edge.to.kind}:${edge.to.id}`))
      .map((edge) => {
        const style = VERIFICATION_EDGE[edge.verification];
        return {
          data: {
            id: edge.id,
            source: `${edge.from.kind}:${edge.from.id}`,
            target: `${edge.to.kind}:${edge.to.id}`,
            label: edge.type.replace(/_/g, ' '),
            color: style.color,
            lineStyle: style.style,
          },
        };
      });
    const elements: ElementDefinition[] = [...nodeElements, ...edgeElements];

    const cy = cytoscape({
      container: containerRef.current,
      elements,
      style: [
        {
          selector: 'node',
          style: {
            'background-color': 'data(color)',
            'border-color': '#171613',
            'border-width': 2,
            width: 'data(size)',
            height: 'data(size)',
            label: 'data(label)',
            color: '#e6e0d4',
            'font-size': '11px',
            'font-family': 'IBM Plex Mono, ui-monospace, monospace',
            'text-valign': 'bottom',
            'text-margin-y': 7,
            'text-max-width': '112px',
            'text-wrap': 'wrap',
            'text-overflow-wrap': 'anywhere',
          },
        },
        {
          selector: 'node:selected',
          style: { 'border-color': '#f2ede3', 'border-width': 3 },
        },
        {
          selector: 'edge',
          style: {
            width: 1.5,
            'line-color': 'data(color)',
            'line-style': 'data(lineStyle)' as unknown as 'solid',
            'target-arrow-color': 'data(color)',
            'target-arrow-shape': 'triangle',
            'arrow-scale': 0.8,
            'curve-style': 'bezier',
            'font-size': '9px',
            color: '#b7afa0',
            'text-rotation': 'autorotate',
            'text-background-color': '#171613',
            'text-background-opacity': 0.9,
            'text-background-padding': '2px',
          },
        },
      ],
      layout: {
        name: 'cose',
        animate: false,
        padding: 44,
        nodeRepulsion: () => 18000,
        idealEdgeLength: () => 150,
        nodeOverlap: 36,
        componentSpacing: 120,
        gravity: 0.45,
        numIter: 1200,
      },
      minZoom: 0.4,
      maxZoom: 2.5,
      wheelSensitivity: 0.25,
    });

    cy.on('tap', 'node', (event) => {
      const id = String(event.target.id());
      setSelected(event.target.data('label') as string);
      onSelectRef.current?.(nodesById.current.get(id) ?? null);
    });
    cy.on('tap', (event) => {
      if (event.target === cy) {
        setSelected(null);
        onSelectRef.current?.(null);
      }
    });
    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [graph, isEmpty]);

  if (isEmpty) {
    return (
      <EmptyState
        className={className}
        title="No graph data"
        description="The relationship graph is empty. Findings and relationships from the intelligence engines will appear here."
      />
    );
  }

  return (
    <div className={cn('overflow-hidden rounded-lg border border-border bg-card', className)}>
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-muted-foreground">
          <span className="inline-flex items-center gap-1.5">
            <span className="size-2 rounded-full bg-info" /> Asset
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="size-2 rounded-full bg-[#8fb28c]" /> Service
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="size-2 rounded-full bg-warning" /> Identity
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="size-2 rounded-full bg-[#9c9484]" /> Package
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="size-2 rounded-full bg-[#b493d6]" /> Role
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="size-2 rounded-full bg-[#e3c06a]" /> Permission
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-px w-4 bg-success" /> Verified
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-px w-4 border-t border-dashed border-info" /> Inferred
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-px w-4 border-t border-dotted border-warning" /> Hypothetical
          </span>
        </div>
        <div className="flex items-center gap-1">
          <Button variant="ghost" size="icon-sm" aria-label="Zoom in" onClick={() => cyRef.current?.zoom(cyRef.current.zoom() * 1.2)}>
            <Plus />
          </Button>
          <Button variant="ghost" size="icon-sm" aria-label="Zoom out" onClick={() => cyRef.current?.zoom(cyRef.current.zoom() / 1.2)}>
            <Minus />
          </Button>
          <Button variant="ghost" size="icon-sm" aria-label="Fit graph" onClick={() => cyRef.current?.fit(undefined, 36)}>
            <Maximize2 />
          </Button>
        </div>
      </div>
      <div className="relative">
        {simulated ? (
          <span className="absolute left-3 top-3 z-10 rounded-md border border-dashed border-warning/50 bg-background/85 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-[0.08em] text-warning backdrop-blur">
            Simulated graph
          </span>
        ) : null}
        <div ref={containerRef} style={{ height }} className="surface-grid w-full" aria-label="Relationship graph" role="img" />
        {selected ? (
          <div className="pointer-events-none absolute bottom-3 right-3 rounded-md border border-border-strong bg-background/90 px-2.5 py-1 text-[11px] text-muted-foreground backdrop-blur">
            Selected: <span className="text-foreground">{selected}</span>
          </div>
        ) : null}
      </div>
    </div>
  );
}
