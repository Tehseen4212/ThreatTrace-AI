import React, { useEffect, useRef, useState, useMemo } from 'react';
import ForceGraph3D from '3d-force-graph';
import * as THREE from 'three';
import {
  RotateCw,
  Maximize2,
  Minimize2,
  RefreshCw,
  Info,
  ExternalLink,
  Shield,
  FileText,
  UserCheck,
  Target,
  Sparkles,
  Play,
  Pause,
  Layers,
  ZoomIn,
  ZoomOut
} from 'lucide-react';
import { Badge } from '../ui/Badge';
import { Button } from '../ui/Button';

const NODE_COLORS = {
  ThreatActor: '#EF4444',     // Red
  Technique: '#10B981',       // Emerald
  Malware: '#F59E0B',         // Amber/Orange
  Tool: '#F97316',            // Orange
  CTIReport: '#38BDF8',       // Light Blue
  Vulnerability: '#A855F7',   // Purple
  Target: '#3B82F6',          // Blue
  Software: '#EAB308',        // Yellow
  DEFAULT: '#94A3B8'          // Slate
};

const NODE_SIZES = {
  ThreatActor: 9,
  CTIReport: 11,
  Technique: 7,
  Malware: 6,
  Tool: 6,
  Vulnerability: 7,
  Target: 6,
  DEFAULT: 5
};

export function KnowledgeGraph3D({ graphData, onNodeSelect, selectedNodeId }) {
  const containerRef = useRef(null);
  const graphInstanceRef = useRef(null);
  const [autoRotate, setAutoRotate] = useState(true);
  const [selectedNode, setSelectedNode] = useState(null);
  const [hoveredNode, setHoveredNode] = useState(null);

  // Format data for 3d-force-graph
  const formattedData = useMemo(() => {
    if (!graphData || !graphData.nodes) {
      return { nodes: [], links: [] };
    }

    const nodeIds = new Set();
    const nodes = (graphData.nodes || []).map((n) => {
      nodeIds.add(n.id);
      const nodeType = n.type || n.data?.type || 'DEFAULT';
      const label = n.label || n.data?.label || n.id;
      return {
        id: n.id,
        name: label,
        type: nodeType,
        val: NODE_SIZES[nodeType] || NODE_SIZES.DEFAULT,
        color: NODE_COLORS[nodeType] || NODE_COLORS.DEFAULT,
        data: n.data || n.properties || {},
        isReport: nodeType === 'CTIReport',
        isActor: nodeType === 'ThreatActor'
      };
    });

    const links = (graphData.edges || [])
      .filter((e) => nodeIds.has(e.source) && nodeIds.has(e.target))
      .map((e, idx) => ({
        id: e.id || `link_${idx}`,
        source: e.source,
        target: e.target,
        type: e.type || e.label || 'RELATED_TO',
        color: 'rgba(255, 255, 255, 0.25)'
      }));

    return { nodes, links };
  }, [graphData]);

  useEffect(() => {
    if (!containerRef.current) return;

    // Clean up previous instance
    if (graphInstanceRef.current) {
      containerRef.current.innerHTML = '';
      graphInstanceRef.current = null;
    }

    const width = containerRef.current.clientWidth || 800;
    const height = containerRef.current.clientHeight || 550;

    const graph = ForceGraph3D()(containerRef.current)
      .width(width)
      .height(height)
      .backgroundColor('#040D12')
      .graphData(formattedData)
      .nodeId('id')
      .nodeLabel((node) => `
        <div style="background: rgba(4, 13, 18, 0.95); padding: 8px 12px; border-radius: 8px; border: 1px solid rgba(82, 201, 122, 0.4); font-family: sans-serif; color: #fff; box-shadow: 0 4px 12px rgba(0,0,0,0.5);">
          <div style="font-size: 10px; font-weight: bold; text-transform: uppercase; color: ${node.color}; letter-spacing: 0.5px;">${node.type}</div>
          <div style="font-size: 13px; font-weight: bold; margin-top: 2px;">${node.name}</div>
          ${node.data?.mitre_id ? `<div style="font-size: 10px; color: #93B1A6; font-family: monospace;">ID: ${node.data.mitre_id}</div>` : ''}
          ${node.data?.tactic ? `<div style="font-size: 10px; color: #52C97A;">Tactic: ${node.data.tactic}</div>` : ''}
          <div style="font-size: 9px; color: #5C8374; margin-top: 4px;">Click to inspect details</div>
        </div>
      `)
      .nodeAutoColorBy('type')
      .nodeVal('val')
      .nodeResolution(24)
      .nodeColor((node) => node.color)
      .linkColor(() => 'rgba(148, 163, 184, 0.25)')
      .linkWidth(1.2)
      .linkDirectionalParticles(2)
      .linkDirectionalParticleWidth(1.8)
      .linkDirectionalParticleSpeed(0.006)
      .linkDirectionalParticleColor(() => '#52C97A')
      .onNodeClick((node) => {
        // Center camera on node
        const distance = 40;
        const distRatio = 1 + distance / Math.hypot(node.x, node.y, node.z);
        graph.cameraPosition(
          { x: node.x * distRatio, y: node.y * distRatio, z: node.z * distRatio },
          node,
          1500
        );
        setSelectedNode(node);
        if (onNodeSelect) onNodeSelect(node);
      })
      .onNodeHover((node) => {
        setHoveredNode(node || null);
        containerRef.current.style.cursor = node ? 'pointer' : 'default';
      });

    // Custom glow sphere for nodes
    graph.nodeThreeObject((node) => {
      const group = new THREE.Group();

      // Core sphere
      const size = (node.val || 5) * 0.8;
      const geometry = new THREE.SphereGeometry(size, 20, 20);
      const material = new THREE.MeshLambertMaterial({
        color: node.color,
        transparent: true,
        opacity: 0.95
      });
      const mesh = new THREE.Mesh(geometry, material);
      group.add(mesh);

      // Outer glow ring
      const ringGeo = new THREE.RingGeometry(size * 1.2, size * 1.4, 24);
      const ringMat = new THREE.MeshBasicMaterial({
        color: node.color,
        side: THREE.DoubleSide,
        transparent: true,
        opacity: 0.35
      });
      const ringMesh = new THREE.Mesh(ringGeo, ringMat);
      ringMesh.lookAt(graph.camera().position);
      group.add(ringMesh);

      return group;
    });

    // Orbit controls auto-rotation
    const controls = graph.controls();
    if (controls) {
      controls.autoRotate = autoRotate;
      controls.autoRotateSpeed = 0.8;
    }

    graphInstanceRef.current = graph;

    // Handle resize
    const handleResize = () => {
      if (containerRef.current && graphInstanceRef.current) {
        graphInstanceRef.current.width(containerRef.current.clientWidth);
        graphInstanceRef.current.height(containerRef.current.clientHeight);
      }
    };
    window.addEventListener('resize', handleResize);

    return () => {
      window.removeEventListener('resize', handleResize);
      if (containerRef.current) {
        containerRef.current.innerHTML = '';
      }
    };
  }, [formattedData]);

  // Handle auto-rotate toggle
  const toggleAutoRotate = () => {
    const next = !autoRotate;
    setAutoRotate(next);
    if (graphInstanceRef.current) {
      const controls = graphInstanceRef.current.controls();
      if (controls) controls.autoRotate = next;
    }
  };

  const resetCamera = () => {
    if (graphInstanceRef.current) {
      graphInstanceRef.current.cameraPosition({ x: 0, y: 0, z: 240 }, { x: 0, y: 0, z: 0 }, 1200);
      setSelectedNode(null);
    }
  };

  const zoomIn = () => {
    if (graphInstanceRef.current) {
      const cam = graphInstanceRef.current.camera();
      graphInstanceRef.current.cameraPosition(
        { x: cam.position.x * 0.7, y: cam.position.y * 0.7, z: cam.position.z * 0.7 },
        undefined,
        500
      );
    }
  };

  const zoomOut = () => {
    if (graphInstanceRef.current) {
      const cam = graphInstanceRef.current.camera();
      graphInstanceRef.current.cameraPosition(
        { x: cam.position.x * 1.4, y: cam.position.y * 1.4, z: cam.position.z * 1.4 },
        undefined,
        500
      );
    }
  };

  return (
    <div className="relative w-full h-[620px] bg-[#040D12] rounded-2xl overflow-hidden border border-[#183D3D] shadow-inner">
      {/* 3D Canvas Mount Point */}
      <div ref={containerRef} className="w-full h-full" />

      {/* Floating 3D Controls Bar */}
      <div className="absolute top-4 left-4 z-10 flex items-center gap-2 bg-[#040D12]/80 backdrop-blur-md px-3 py-2 rounded-xl border border-white/10 text-white shadow-lg">
        <button
          onClick={toggleAutoRotate}
          className={`p-1.5 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-all ${
            autoRotate
              ? 'bg-[#52C97A] text-[#040D12]'
              : 'bg-white/10 hover:bg-white/20 text-white'
          }`}
          title={autoRotate ? 'Pause Rotation' : 'Auto Rotate'}
        >
          {autoRotate ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
          <span className="text-[11px]">{autoRotate ? 'Rotating' : 'Paused'}</span>
        </button>

        <div className="w-px h-4 bg-white/20" />

        <button
          onClick={zoomIn}
          className="p-1.5 rounded-lg bg-white/10 hover:bg-white/20 text-white transition-colors"
          title="Zoom In"
        >
          <ZoomIn className="w-3.5 h-3.5" />
        </button>

        <button
          onClick={zoomOut}
          className="p-1.5 rounded-lg bg-white/10 hover:bg-white/20 text-white transition-colors"
          title="Zoom Out"
        >
          <ZoomOut className="w-3.5 h-3.5" />
        </button>

        <button
          onClick={resetCamera}
          className="p-1.5 rounded-lg bg-white/10 hover:bg-white/20 text-white transition-colors flex items-center gap-1 text-[11px]"
          title="Reset Camera View"
        >
          <RotateCw className="w-3.5 h-3.5" />
          <span>Reset</span>
        </button>
      </div>

      {/* 3D Legend Bar */}
      <div className="absolute bottom-4 left-4 z-10 bg-[#040D12]/85 backdrop-blur-md px-4 py-2.5 rounded-xl border border-white/10 text-white flex items-center gap-4 text-xs">
        <div className="flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-full bg-[#EF4444]" />
          <span className="text-[11px] text-white/80">Threat Actor</span>
        </div>
        <div className="flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-full bg-[#10B981]" />
          <span className="text-[11px] text-white/80">Technique</span>
        </div>
        <div className="flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-full bg-[#F59E0B]" />
          <span className="text-[11px] text-white/80">Malware/Tool</span>
        </div>
        <div className="flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-full bg-[#38BDF8]" />
          <span className="text-[11px] text-white/80">CTI Report</span>
        </div>
        <div className="flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-full bg-[#A855F7]" />
          <span className="text-[11px] text-white/80">Vulnerability</span>
        </div>
      </div>

      {/* Node Detail Inspector Drawer */}
      {selectedNode && (
        <div className="absolute top-4 right-4 z-20 w-80 bg-[#040D12]/95 backdrop-blur-md border border-[#52C97A]/40 rounded-2xl p-4 text-white shadow-2xl animate-in fade-in slide-in-from-right-4 duration-200">
          <div className="flex items-start justify-between pb-3 border-b border-white/10">
            <div>
              <span
                className="text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-md"
                style={{ backgroundColor: `${selectedNode.color}30`, color: selectedNode.color }}
              >
                {selectedNode.type}
              </span>
              <h3 className="text-sm font-bold text-white mt-1">{selectedNode.name}</h3>
            </div>
            <button
              onClick={() => setSelectedNode(null)}
              className="text-white/60 hover:text-white p-1 rounded-lg hover:bg-white/10 text-xs"
            >
              ✕
            </button>
          </div>

          <div className="mt-3 space-y-2 text-xs text-white/80 max-h-72 overflow-y-auto pr-1">
            {selectedNode.data?.mitre_id && (
              <div>
                <span className="text-[#5C8374] block text-[10px] uppercase font-bold">MITRE ID</span>
                <span className="font-mono text-[#52C97A] font-bold">{selectedNode.data.mitre_id}</span>
              </div>
            )}
            {selectedNode.data?.tactic && (
              <div>
                <span className="text-[#5C8374] block text-[10px] uppercase font-bold">ATT&CK Tactic</span>
                <span className="font-semibold text-white">{selectedNode.data.tactic}</span>
              </div>
            )}
            {selectedNode.data?.aliases && selectedNode.data.aliases.length > 0 && (
              <div>
                <span className="text-[#5C8374] block text-[10px] uppercase font-bold">Known Aliases</span>
                <span className="text-white/90">{selectedNode.data.aliases.join(', ')}</span>
              </div>
            )}
            {selectedNode.data?.description && (
              <div>
                <span className="text-[#5C8374] block text-[10px] uppercase font-bold">Description</span>
                <p className="text-[11px] text-white/70 leading-relaxed line-clamp-4">
                  {selectedNode.data.description}
                </p>
              </div>
            )}
            {selectedNode.data?.evidence && (
              <div>
                <span className="text-[#5C8374] block text-[10px] uppercase font-bold">Extracted Evidence</span>
                <p className="text-[11px] italic text-[#52C97A]/90 bg-white/5 p-2 rounded-lg border border-white/5">
                  "{selectedNode.data.evidence}"
                </p>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
