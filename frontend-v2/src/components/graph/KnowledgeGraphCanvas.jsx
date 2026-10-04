import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  ReactFlow,
  Background,
  Controls,
  MiniMap,
  useNodesState,
  useEdgesState,
  MarkerType,
  Panel,
  BackgroundVariant
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';

import {
  Search,
  Filter,
  Maximize2,
  Minimize2,
  RefreshCw,
  Layers,
  Info,
  ExternalLink,
  ChevronRight,
  Shield,
  FileText,
  UserCheck,
  Target,
  Sparkles,
  X,
  Plus
} from 'lucide-react';
import { nodeTypes } from './CustomNodes';
import { autoLayoutGraph } from './layoutUtils';
import { KnowledgeGraph3D } from './KnowledgeGraph3D';
import { Badge } from '../ui/Badge';
import { Button } from '../ui/Button';
import { ShimmerButton } from '../ui/ShimmerButton';

export function KnowledgeGraphCanvas({
  jobId,
  reportData,
  initialQuery = 'report_neighborhood'
}) {
  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);
  const [loading, setLoading] = useState(true);
  const [selectedNode, setSelectedNode] = useState(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [filterType, setFilterType] = useState('ALL');
  const [viewMode, setViewMode] = useState('2d'); // '2d' | '3d'
  const [rawGraphData, setRawGraphData] = useState({ nodes: [], edges: [] });

  const report = reportData?.report || {};
  const reportId = report.report_id || jobId;

  // Load Graph Data from API
  const fetchGraphData = useCallback(async (queryType = 'report_neighborhood', paramVal = null) => {
    setLoading(true);
    try {
      let url = '';
      if (queryType === 'report_neighborhood') {
        const idToUse = paramVal || reportId || jobId;
        url = idToUse ? `/api/graph/report/${idToUse}?depth=2` : `/api/graph/query?type=overview`;
      } else if (queryType === 'actor_techniques') {
        url = `/api/graph/query?type=actor_techniques&actor=${encodeURIComponent(paramVal || 'APT28')}`;
      } else if (queryType === 'technique_reports') {
        url = `/api/graph/query?type=technique_reports&technique=${encodeURIComponent(paramVal || 'T1059.001')}`;
      } else {
        url = `/api/graph/query?type=overview`;
      }

      const res = await fetch(url);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();

      setRawGraphData(data);

      // Format Nodes & Auto-Layout
      const rawNodes = (data.nodes || []).map((n) => ({
        id: n.id,
        type: n.type,
        data: {
          ...n.data,
          ...n.properties,
          label: n.label,
          type: n.type,
        },
        position: { x: 0, y: 0 },
      }));

      // Format Edges
      const rawEdges = (data.edges || []).map((e, idx) => {
        const edgeType = e.type || e.label || 'RELATED_TO';
        let strokeColor = '#94a3b8';
        if (edgeType === 'CONTAINS') strokeColor = '#183D3D';
        if (edgeType === 'SUPPORTS') strokeColor = '#059669';
        if (edgeType === 'USES' || edgeType === 'DEPLOYS') strokeColor = '#dc2626';
        if (edgeType === 'ASSOCIATED_WITH') strokeColor = '#7f1d1d';

        return {
          id: e.id || `edge-${idx}`,
          source: e.source,
          target: e.target,
          label: edgeType,
          type: 'smoothstep',
          animated: edgeType === 'SUPPORTS' || edgeType === 'USES',
          style: { stroke: strokeColor, strokeWidth: 1.8 },
          labelStyle: { fill: strokeColor, fontWeight: 600, fontSize: 10 },
          labelBgStyle: { fill: '#ffffff', fillOpacity: 0.85 },
          markerEnd: {
            type: MarkerType.ArrowClosed,
            width: 14,
            height: 14,
            color: strokeColor,
          },
        };
      });

      const positioned = autoLayoutGraph(rawNodes, rawEdges, data.root_id);
      setNodes(positioned);
      setEdges(rawEdges);
    } catch (err) {
      console.error('Failed to load knowledge graph:', err);
    } finally {
      setLoading(false);
    }
  }, [reportId, jobId, setNodes, setEdges]);

  useEffect(() => {
    fetchGraphData('report_neighborhood');
  }, [fetchGraphData]);

  // Handle Node Selection
  const onNodeClick = useCallback((event, node) => {
    setSelectedNode(node);
  }, []);

  // Filtered nodes
  const displayNodes = useMemo(() => {
    return nodes.map((n) => {
      const matchesType = filterType === 'ALL' || n.type === filterType;
      const matchesSearch =
        !searchQuery ||
        n.data?.label?.toLowerCase().includes(searchQuery.toLowerCase()) ||
        n.id.toLowerCase().includes(searchQuery.toLowerCase());

      return {
        ...n,
        hidden: !matchesType || !matchesSearch,
      };
    });
  }, [nodes, filterType, searchQuery]);

  // Expand Neighbors of Selected Node
  const handleExpandNode = async () => {
    if (!selectedNode) return;
    const ntype = selectedNode.type;
    if (ntype === 'ThreatActor') {
      const actorName = selectedNode.data?.name || selectedNode.data?.label;
      fetchGraphData('actor_techniques', actorName);
    } else if (ntype === 'Technique') {
      const techId = selectedNode.data?.technique_id || selectedNode.id.replace('technique:', '');
      fetchGraphData('technique_reports', techId);
    } else if (ntype === 'CTIReport') {
      fetchGraphData('report_neighborhood', selectedNode.id.replace('report:', ''));
    }
  };

  return (
    <div className="relative w-full h-[680px] rounded-2xl border border-[#D9E7E3] bg-[#040D12] overflow-hidden shadow-2xl flex">
      {/* Top Left Toolbar Panel */}
      <div className="absolute top-4 left-4 z-20 flex items-center gap-2 flex-wrap max-w-2xl pointer-events-auto">
        {/* Search Input */}
        <div className="relative">
          <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-[#93B1A6]" />
          <input
            type="text"
            placeholder="Search graph entities..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="pl-8 pr-3 py-1.5 text-xs rounded-xl bg-[#183D3D]/80 border border-[#5C8374]/40 text-white placeholder-[#93B1A6] focus:outline-none focus:ring-2 focus:ring-[#4FBE8D] w-48 transition-all"
          />
        </div>

        {/* Filter Pills */}
        <div className="flex items-center gap-1 bg-[#183D3D]/70 p-1 rounded-xl border border-[#5C8374]/40 backdrop-blur-md">
          {['ALL', 'ThreatActor', 'CTIReport', 'Technique', 'Evidence'].map((type) => (
            <button
              key={type}
              onClick={() => setFilterType(type)}
              className={`px-2.5 py-1 text-[11px] font-semibold rounded-lg transition-all ${
                filterType === type
                  ? 'bg-[#4FBE8D] text-[#040D12] shadow-sm'
                  : 'text-[#93B1A6] hover:text-white'
              }`}
            >
              {type === 'ALL' ? 'All Entities' : type}
            </button>
          ))}
        </div>

        {/* 2D / 3D View Mode Toggle */}
        <div className="flex items-center bg-[#040D12] p-1 rounded-xl border border-[#5C8374]/40">
          <button
            onClick={() => setViewMode('2d')}
            className={`px-2.5 py-1 rounded-lg text-xs font-bold transition-all ${
              viewMode === '2d'
                ? 'bg-[#183D3D] text-white shadow-xs'
                : 'text-[#93B1A6] hover:text-white'
            }`}
          >
            2D Canvas
          </button>
          <button
            onClick={() => setViewMode('3d')}
            className={`px-2.5 py-1 rounded-lg text-xs font-bold flex items-center gap-1.5 transition-all ${
              viewMode === '3d'
                ? 'bg-[#52C97A] text-[#040D12] shadow-xs'
                : 'text-[#93B1A6] hover:text-white'
            }`}
          >
            <Sparkles className="w-3 h-3 text-purple-400" />
            3D Force
          </button>
        </div>

        {/* Reset / Reload Button */}
        <button
          onClick={() => fetchGraphData('report_neighborhood')}
          className="p-2 rounded-xl bg-[#183D3D]/70 border border-[#5C8374]/40 text-[#93B1A6] hover:text-white transition-colors"
          title="Reset Graph View"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
        </button>
      </div>

      {/* Top Right Graph Stats Badge */}
      <div className="absolute top-4 right-4 z-20 pointer-events-auto flex items-center gap-2">
        <div className="px-3 py-1.5 rounded-xl bg-[#183D3D]/80 border border-[#5C8374]/40 text-xs font-mono text-[#93B1A6] backdrop-blur-md flex items-center gap-2">
          <span className="w-2 h-2 rounded-full bg-[#4FBE8D] animate-pulse" />
          <span>{rawGraphData.node_count || nodes.length} Nodes</span>
          <span>•</span>
          <span>{rawGraphData.edge_count || edges.length} Edges</span>
        </div>
      </div>

      {/* Main Graph Canvas (2D Flow or 3D Force) */}
      <div className="flex-1 w-full h-full relative">
        {viewMode === '3d' ? (
          <KnowledgeGraph3D
            graphData={rawGraphData}
            onNodeSelect={(n) => {
              setSelectedNode({
                id: n.id,
                type: n.type,
                data: {
                  ...n.data,
                  label: n.name,
                  type: n.type
                }
              });
            }}
          />
        ) : (
          <ReactFlow
            nodes={displayNodes}
            edges={edges}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            onNodeClick={onNodeClick}
            nodeTypes={nodeTypes}
            fitView
            fitViewOptions={{ padding: 0.25 }}
            minZoom={0.2}
            maxZoom={2.5}
          >
            {/* Cyber Ambient Background Grid */}
            <Background
              variant={BackgroundVariant.Dots}
              gap={20}
              size={1.2}
              color="#183D3D"
            />

            <Controls className="!bg-[#183D3D] !border-[#5C8374]/40 !fill-white !text-white !rounded-xl !shadow-xl" />
            <MiniMap
              nodeColor={(n) => {
                if (n.type === 'ThreatActor') return '#dc2626';
                if (n.type === 'CTIReport') return '#4FBE8D';
                if (n.type === 'Technique') return '#d97706';
                if (n.type === 'Evidence') return '#059669';
                return '#94a3b8';
              }}
              className="!bg-[#040D12] !border-[#183D3D] !rounded-xl !overflow-hidden"
            />
          </ReactFlow>
        )}
      </div>

      {/* Side Inspector Drawer for Selected Node */}
      {selectedNode && (
        <div className="w-80 border-l border-[#183D3D] bg-[#040D12]/95 backdrop-blur-xl p-5 flex flex-col justify-between z-30 animate-slideLeft">
          <div className="space-y-4">
            {/* Header */}
            <div className="flex items-start justify-between gap-2 border-b border-[#183D3D] pb-3">
              <div>
                <Badge
                  variant={
                    selectedNode.type === 'ThreatActor'
                      ? 'critical'
                      : selectedNode.type === 'CTIReport'
                      ? 'observed'
                      : selectedNode.type === 'Technique'
                      ? 'reconstructed'
                      : 'info'
                  }
                  className="text-[10px]"
                >
                  {selectedNode.type}
                </Badge>
                <h3 className="text-sm font-bold text-white mt-1 leading-snug">
                  {selectedNode.data?.label || selectedNode.id}
                </h3>
              </div>
              <button
                onClick={() => setSelectedNode(null)}
                className="p-1 text-[#93B1A6] hover:text-white transition-colors"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Entity Attributes */}
            <div className="space-y-3 text-xs">
              {selectedNode.data?.technique_id && (
                <div className="p-2.5 rounded-lg bg-[#183D3D]/50 border border-[#5C8374]/30">
                  <span className="text-[10px] text-[#93B1A6] uppercase font-bold">ATT&CK Technique ID</span>
                  <p className="font-mono text-sm font-bold text-[#fde68a] mt-0.5">
                    {selectedNode.data.technique_id}
                  </p>
                </div>
              )}

              {selectedNode.data?.evidence_text && (
                <div className="p-2.5 rounded-lg bg-[#183D3D]/50 border border-[#5C8374]/30">
                  <span className="text-[10px] text-[#93B1A6] uppercase font-bold">Evidence Excerpt</span>
                  <p className="text-[#EEF5F3] italic mt-1 leading-relaxed">
                    "{selectedNode.data.evidence_text}"
                  </p>
                </div>
              )}

              {selectedNode.data?.confidence && (
                <div className="flex items-center justify-between p-2 rounded-lg bg-[#183D3D]/40">
                  <span className="text-[#93B1A6]">Extraction Confidence</span>
                  <span className="font-mono font-bold text-[#4FBE8D]">
                    {Math.round(selectedNode.data.confidence * 100)}%
                  </span>
                </div>
              )}

              {selectedNode.data?.aliases && selectedNode.data.aliases.length > 0 && (
                <div className="p-2.5 rounded-lg bg-[#183D3D]/40">
                  <span className="text-[10px] text-[#93B1A6] uppercase font-bold">Known Aliases</span>
                  <p className="text-white mt-0.5">{selectedNode.data.aliases.join(', ')}</p>
                </div>
              )}

              {selectedNode.data?.description && (
                <div className="p-2.5 rounded-lg bg-[#183D3D]/30 max-h-36 overflow-y-auto">
                  <span className="text-[10px] text-[#93B1A6] uppercase font-bold">MITRE Description</span>
                  <p className="text-[#93B1A6] text-[11px] mt-1 leading-relaxed">
                    {selectedNode.data.description.slice(0, 240)}...
                  </p>
                </div>
              )}
            </div>
          </div>

          {/* Action Buttons */}
          <div className="pt-4 border-t border-[#183D3D] space-y-2">
            <ShimmerButton
              variant="primary"
              size="sm"
              className="w-full bg-[#4FBE8D] text-[#040D12] font-semibold"
              onClick={handleExpandNode}
              icon={Plus}
            >
              Expand Neighborhood
            </ShimmerButton>

            {selectedNode.data?.technique_id && (
              <a
                href={`https://attack.mitre.org/techniques/${selectedNode.data.technique_id.replace('.', '/')}/`}
                target="_blank"
                rel="noopener noreferrer"
                className="w-full inline-flex items-center justify-center gap-1.5 py-2 px-3 text-xs font-semibold text-[#93B1A6] hover:text-white bg-[#183D3D]/50 hover:bg-[#183D3D] rounded-xl transition-colors"
              >
                <span>View on MITRE ATT&CK</span>
                <ExternalLink className="w-3.5 h-3.5" />
              </a>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
