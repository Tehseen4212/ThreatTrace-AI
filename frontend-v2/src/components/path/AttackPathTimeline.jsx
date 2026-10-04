import React, { useState } from 'react';
import {
  GitBranch,
  ArrowRight,
  ShieldCheck,
  Calendar,
  Layers,
  Sparkles,
  Info,
  CheckCircle2,
  AlertTriangle,
  ChevronRight,
  Maximize2,
  Minimize2,
  FileText
} from 'lucide-react';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '../ui/Card';
import { Badge } from '../ui/Badge';
import { Button } from '../ui/Button';
import { EpistemicBadge } from '../ui/EpistemicBadge';
import { EpistemicAlert } from '../ui/EpistemicAlert';

export function AttackPathTimeline({ pathData, reportData }) {
  const [selectedNodeId, setSelectedNodeId] = useState(null);
  const [viewMode, setViewMode] = useState('stepper'); // 'stepper' | 'cards'

  // Extract path data from props
  const path = pathData || reportData?.report?.attack_path || reportData?.attack_path || { nodes: [], edges: [] };
  const nodes = path.nodes || [];
  const edges = path.edges || [];
  const totalSteps = path.total_steps || nodes.length;
  const observedEdges = path.observed_edges_count || edges.filter((e) => e.epistemic_tier === 'OBSERVED').length;
  const reconstructedEdges = path.reconstructed_edges_count || edges.filter((e) => e.epistemic_tier === 'RECONSTRUCTED').length;

  if (nodes.length === 0) {
    return (
      <Card className="bg-white border-[#D9E7E3]">
        <CardContent className="p-8 text-center text-sm text-[#5C8374] space-y-2">
          <GitBranch className="w-8 h-8 mx-auto text-[#93B1A6] mb-2 animate-pulse" />
          <p className="font-semibold text-[#040D12]">No Attack Path Reconstructed</p>
          <p className="text-xs text-[#5C8374]">
            Requires at least 2 mapped MITRE ATT&CK techniques with sequence or kill-chain evidence.
          </p>
        </CardContent>
      </Card>
    );
  }

  const selectedNode = nodes.find((n) => n.id === selectedNodeId) || nodes[0];

  return (
    <div className="space-y-6">
      {/* Header & Stats Card */}
      <Card className="bg-white border-[#D9E7E3] overflow-hidden shadow-sm">
        <CardHeader className="border-b border-[#D9E7E3] bg-[#EEF5F3]/50 pb-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <div className="flex items-center gap-2 mb-1 flex-wrap">
                <EpistemicBadge tier="RECONSTRUCTED" size="sm" />
                <Badge variant="outline" className="text-[10px] font-mono border-[#D9E7E3] text-[#183D3D]">
                  {totalSteps} Kill-Chain Steps
                </Badge>
                <Badge variant="outline" className="text-[10px] font-mono border-emerald-300 bg-emerald-50 text-emerald-800">
                  {observedEdges} Observed Transitions
                </Badge>
                <Badge variant="outline" className="text-[10px] font-mono border-blue-300 bg-blue-50 text-blue-800">
                  {reconstructedEdges} Inferred Transitions
                </Badge>
              </div>
              <CardTitle className="flex items-center gap-2 text-lg">
                <GitBranch className="w-5 h-5 text-[#183D3D]" />
                Evidence-Backed Adversary Attack Path Progression
              </CardTitle>
              <CardDescription className="text-xs text-[#5C8374] mt-0.5">
                Chronologically ordered execution chain derived from explicit textual narrative markers and MITRE tactic stages.
              </CardDescription>
            </div>

            {/* View Mode Toggle */}
            <div className="flex items-center gap-1.5 bg-[#EEF5F3] p-1 rounded-lg border border-[#D9E7E3]">
              <button
                onClick={() => setViewMode('stepper')}
                className={`px-2.5 py-1 rounded text-xs font-semibold transition-all ${
                  viewMode === 'stepper' ? 'bg-[#183D3D] text-white shadow-sm' : 'text-[#5C8374] hover:text-[#040D12]'
                }`}
              >
                Interactive Flow
              </button>
              <button
                onClick={() => setViewMode('cards')}
                className={`px-2.5 py-1 rounded text-xs font-semibold transition-all ${
                  viewMode === 'cards' ? 'bg-[#183D3D] text-white shadow-sm' : 'text-[#5C8374] hover:text-[#040D12]'
                }`}
              >
                Step-by-Step Cards
              </button>
            </div>
          </div>
        </CardHeader>

        <CardContent className="p-5 space-y-6">
          {/* Epistemic Transition Legend Banner */}
          <div className="flex items-center justify-between gap-4 p-3 rounded-xl bg-[#EEF5F3]/80 border border-[#D9E7E3] text-xs flex-wrap">
            <div className="flex items-center gap-2">
              <span className="font-bold text-[#183D3D]">Transition Legend:</span>
              <div className="flex items-center gap-1">
                <span className="w-4 h-0.5 bg-emerald-500 inline-block" />
                <span className="text-[11px] font-semibold text-emerald-800">Solid Green = Observed (Explicit Text Flow)</span>
              </div>
              <span className="text-[#93B1A6]">|</span>
              <div className="flex items-center gap-1">
                <span className="w-4 h-0.5 border-t-2 border-dashed border-blue-500 inline-block" />
                <span className="text-[11px] font-semibold text-blue-800">Dashed Blue = Reconstructed (Tactic Kill-Chain)</span>
              </div>
            </div>
            <div className="text-[11px] text-[#5C8374]">
              Connected strictly on verified sequence logic — unlinked techniques remain unjoined.
            </div>
          </div>

          {/* 1. HORIZONTAL INTERACTIVE FLOW VIEW */}
          {viewMode === 'stepper' && (
            <div className="space-y-6">
              <div className="overflow-x-auto pb-4 pt-2">
                <div className="flex items-center gap-2 min-w-max px-2">
                  {nodes.map((node, idx) => {
                    const isSelected = selectedNode?.id === node.id;
                    const nextEdge = edges.find((e) => e.source === node.id);

                    return (
                      <React.Fragment key={node.id}>
                        {/* Node Card */}
                        <div
                          onClick={() => setSelectedNodeId(node.id)}
                          className={`relative cursor-pointer rounded-2xl p-4 transition-all duration-300 w-56 border-2 select-none ${
                            isSelected
                              ? 'border-[#183D3D] bg-white shadow-lg ring-2 ring-[#4FBE8D]/30 -translate-y-1'
                              : 'border-[#D9E7E3] bg-[#EEF5F3]/50 hover:bg-white hover:border-[#93B1A6]'
                          }`}
                        >
                          {/* Step Number Bubble */}
                          <div className="flex items-center justify-between mb-2">
                            <span className="w-6 h-6 rounded-lg bg-[#183D3D] text-white font-mono font-bold text-xs flex items-center justify-center">
                              {node.step_number || idx + 1}
                            </span>
                            <EpistemicBadge tier={node.epistemic_tier || 'OBSERVED'} size="sm" />
                          </div>

                          {/* Technique ID & Tactic */}
                          <div className="space-y-1">
                            <div className="flex items-center gap-1.5">
                              <code className="text-xs font-bold text-[#183D3D]">{node.technique_id}</code>
                              <span className="text-[10px] text-[#5C8374] font-mono">
                                {Math.round((node.confidence || 0.85) * 100)}% conf
                              </span>
                            </div>
                            <h4 className="text-xs font-bold text-[#040D12] line-clamp-1" title={node.technique_name}>
                              {node.technique_name}
                            </h4>
                            <p className="text-[10px] text-[#5C8374] uppercase font-semibold capitalize tracking-wider">
                              {node.tactic?.replace('-', ' ') || 'Execution'}
                            </p>
                          </div>

                          {/* Indicator of Temporal Cue */}
                          {node.temporal_cue && (
                            <div className="mt-2 text-[9px] font-semibold text-emerald-800 bg-emerald-50 px-1.5 py-0.5 rounded border border-emerald-200 truncate">
                              Marker: {node.temporal_cue}
                            </div>
                          )}
                        </div>

                        {/* Transition Connector Arrow */}
                        {idx < nodes.length - 1 && (
                          <div className="flex flex-col items-center justify-center px-1">
                            {nextEdge?.epistemic_tier === 'OBSERVED' ? (
                              <div className="flex items-center text-emerald-600">
                                <span className="w-8 h-1 bg-emerald-500 rounded" />
                                <ChevronRight className="w-5 h-5 -ml-2 text-emerald-600 stroke-[3]" />
                              </div>
                            ) : (
                              <div className="flex items-center text-blue-600">
                                <span className="w-8 border-t-2 border-dashed border-blue-500" />
                                <ChevronRight className="w-5 h-5 -ml-2 text-blue-600 stroke-[2.5]" />
                              </div>
                            )}
                            <span className="text-[8px] font-bold uppercase tracking-wider text-[#5C8374] mt-0.5">
                              {nextEdge?.epistemic_tier === 'OBSERVED' ? 'Observed' : 'Inferred'}
                            </span>
                          </div>
                        )}
                      </React.Fragment>
                    );
                  })}
                </div>
              </div>

              {/* Selected Step Inspector Box */}
              {selectedNode && (
                <div className="rounded-xl border border-[#183D3D]/30 bg-[#EEF5F3] p-4 space-y-3 animate-fadeIn">
                  <div className="flex items-center justify-between flex-wrap gap-2">
                    <div className="flex items-center gap-2">
                      <span className="w-6 h-6 rounded-lg bg-[#183D3D] text-white font-mono font-bold text-xs flex items-center justify-center">
                        #{selectedNode.step_number}
                      </span>
                      <h4 className="text-sm font-bold text-[#040D12]">
                        {selectedNode.technique_id} — {selectedNode.technique_name}
                      </h4>
                      <Badge variant="secondary" className="capitalize text-xs">
                        {selectedNode.tactic?.replace('-', ' ')}
                      </Badge>
                    </div>
                    <EpistemicBadge tier={selectedNode.epistemic_tier || 'OBSERVED'} size="sm" />
                  </div>

                  {selectedNode.evidence ? (
                    <div className="p-3 rounded-lg bg-white border border-[#D9E7E3] text-xs italic text-[#040D12] leading-relaxed">
                      "{selectedNode.evidence}"
                    </div>
                  ) : (
                    <p className="text-xs text-[#5C8374] italic">
                      Inferred kill-chain progression without direct verbatim evidence string.
                    </p>
                  )}

                  {/* Transition Rationale if there's an outgoing edge */}
                  {(() => {
                    const edge = edges.find((e) => e.source === selectedNode.id);
                    if (!edge) return null;
                    return (
                      <div className="text-[11px] text-[#5C8374] flex items-center gap-2 pt-1 border-t border-[#D9E7E3]">
                        <span className="font-bold text-[#183D3D]">Progression to Next Step:</span>
                        <span>{edge.reason}</span>
                        <Badge
                          variant={edge.epistemic_tier === 'OBSERVED' ? 'observed' : 'reconstructed'}
                          className="text-[9px] py-0 ml-auto"
                        >
                          {edge.epistemic_tier} Edge
                        </Badge>
                      </div>
                    );
                  })()}
                </div>
              )}
            </div>
          )}

          {/* 2. VERTICAL STEP-BY-STEP CARDS VIEW */}
          {viewMode === 'cards' && (
            <div className="space-y-4">
              {nodes.map((node, idx) => {
                const incomingEdge = edges.find((e) => e.target === node.id);

                return (
                  <div key={node.id} className="space-y-2">
                    {/* Incoming transition indicator */}
                    {incomingEdge && (
                      <div className="flex items-center gap-2 pl-6 text-xs text-[#5C8374]">
                        <div
                          className={`w-0.5 h-6 ${
                            incomingEdge.epistemic_tier === 'OBSERVED' ? 'bg-emerald-500' : 'border-l-2 border-dashed border-blue-500'
                          }`}
                        />
                        <span className="font-semibold text-[#183D3D]">
                          {incomingEdge.epistemic_tier === 'OBSERVED' ? 'Observed Transition:' : 'Kill-Chain Progression:'}
                        </span>
                        <span className="italic">{incomingEdge.reason}</span>
                      </div>
                    )}

                    {/* Step Card */}
                    <div className="rounded-xl border-2 border-[#D9E7E3] bg-white p-4 space-y-2.5 shadow-sm hover:border-[#183D3D] transition-colors">
                      <div className="flex items-center justify-between flex-wrap gap-2">
                        <div className="flex items-center gap-2.5">
                          <span className="w-6 h-6 rounded-md bg-[#183D3D] text-white font-mono font-bold text-xs flex items-center justify-center">
                            {node.step_number || idx + 1}
                          </span>
                          <code className="text-xs font-bold text-[#183D3D] bg-[#EEF5F3] px-2 py-0.5 rounded">
                            {node.technique_id}
                          </code>
                          <h4 className="text-sm font-bold text-[#040D12]">{node.technique_name}</h4>
                          <Badge variant="secondary" className="capitalize text-[11px]">
                            {node.tactic?.replace('-', ' ')}
                          </Badge>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-mono font-bold text-[#183D3D]">
                            {Math.round((node.confidence || 0.85) * 100)}% conf
                          </span>
                          <EpistemicBadge tier={node.epistemic_tier || 'OBSERVED'} size="sm" />
                        </div>
                      </div>

                      {node.evidence && (
                        <div className="p-3 rounded-lg bg-[#EEF5F3]/70 border border-[#D9E7E3] text-xs italic text-[#040D12] leading-relaxed">
                          "{node.evidence}"
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
