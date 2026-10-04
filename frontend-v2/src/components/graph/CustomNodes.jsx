import React, { memo } from 'react';
import { Handle, Position } from '@xyflow/react';
import {
  FileText,
  UserCheck,
  Target,
  Search,
  Binary,
  AlertTriangle,
  Wrench,
  Globe,
  Sparkles
} from 'lucide-react';

export const CTIReportNode = memo(({ data, selected }) => {
  return (
    <div
      className={`px-4 py-3 rounded-2xl bg-[#183D3D] text-white shadow-xl border-2 transition-all duration-300 min-w-[240px] max-w-[300px] ${
        selected ? 'border-[#4FBE8D] ring-4 ring-[#4FBE8D]/30 scale-105' : 'border-[#93B1A6]/50 hover:border-[#4FBE8D]'
      }`}
    >
      <Handle type="target" position={Position.Top} className="!bg-[#4FBE8D] !w-2.5 !h-2.5" />
      
      <div className="flex items-center gap-2.5 mb-1.5">
        <div className="w-8 h-8 rounded-xl bg-white/10 flex items-center justify-center flex-shrink-0 text-[#4FBE8D]">
          <FileText className="w-4 h-4" />
        </div>
        <div className="min-w-0">
          <span className="text-[10px] uppercase tracking-wider font-bold text-[#4FBE8D]">CTI Report</span>
          <h4 className="text-xs font-bold text-white truncate leading-tight">{data.label || 'Report'}</h4>
        </div>
      </div>

      {data.source_name && (
        <p className="text-[11px] text-[#93B1A6] truncate">Source: {data.source_name}</p>
      )}

      <Handle type="source" position={Position.Bottom} className="!bg-[#4FBE8D] !w-2.5 !h-2.5" />
    </div>
  );
});

export const ThreatActorNode = memo(({ data, selected }) => {
  return (
    <div
      className={`px-4 py-3 rounded-2xl bg-gradient-to-br from-[#7f1d1d] to-[#991b1b] text-white shadow-xl border-2 transition-all duration-300 min-w-[200px] max-w-[260px] ${
        selected ? 'border-[#f87171] ring-4 ring-[#f87171]/30 scale-105' : 'border-[#dc2626]/60 hover:border-white'
      }`}
    >
      <Handle type="target" position={Position.Top} className="!bg-[#f87171] !w-2.5 !h-2.5" />

      <div className="flex items-center gap-2.5">
        <div className="w-8 h-8 rounded-xl bg-white/15 flex items-center justify-center flex-shrink-0 text-white">
          <UserCheck className="w-4 h-4" />
        </div>
        <div className="min-w-0">
          <span className="text-[10px] uppercase tracking-wider font-bold text-red-200">Threat Actor</span>
          <h4 className="text-xs font-bold text-white truncate">{data.label || data.name}</h4>
        </div>
      </div>

      {data.aliases && data.aliases.length > 0 && (
        <p className="text-[10px] text-red-200 mt-1 truncate">
          aka: {data.aliases.slice(0, 2).join(', ')}
        </p>
      )}

      <Handle type="source" position={Position.Bottom} className="!bg-[#f87171] !w-2.5 !h-2.5" />
      <Handle type="source" position={Position.Right} id="right" className="!bg-[#f87171] !w-2.5 !h-2.5" />
    </div>
  );
});

export const TechniqueNode = memo(({ data, selected }) => {
  const tid = data.technique_id || data.mitre_id || data.label?.split(':')[0] || 'T0000';
  const name = data.name || (data.label?.includes(':') ? data.label.split(':')[1] : data.label);

  return (
    <div
      className={`px-3.5 py-2.5 rounded-xl bg-white text-[#040D12] shadow-md border-2 transition-all duration-300 min-w-[190px] max-w-[240px] ${
        selected ? 'border-[#d97706] ring-4 ring-[#d97706]/20 scale-105 bg-[#fef3c7]/20' : 'border-[#f59e0b]/50 hover:border-[#d97706]'
      }`}
    >
      <Handle type="target" position={Position.Top} className="!bg-[#d97706] !w-2.5 !h-2.5" />

      <div className="flex items-center justify-between gap-1 mb-1">
        <span className="px-1.5 py-0.5 rounded bg-[#fef3c7] text-[#92400e] font-mono font-bold text-[10px] border border-[#fde68a]">
          {tid}
        </span>
        {data.tactics && data.tactics.length > 0 && (
          <span className="text-[9px] uppercase font-semibold text-[#b45309] capitalize truncate">
            {data.tactics[0]}
          </span>
        )}
      </div>

      <h5 className="text-xs font-bold text-[#040D12] truncate leading-tight">{name}</h5>

      <Handle type="source" position={Position.Bottom} className="!bg-[#d97706] !w-2.5 !h-2.5" />
    </div>
  );
});

export const EvidenceNode = memo(({ data, selected }) => {
  const confPct = Math.round((data.confidence || 0.85) * 100);

  return (
    <div
      className={`p-3 rounded-xl bg-[#EEF5F3] text-[#040D12] shadow-sm border transition-all duration-300 min-w-[210px] max-w-[250px] ${
        selected ? 'border-[#059669] ring-4 ring-[#059669]/20 scale-105 bg-white' : 'border-[#93B1A6]/60 hover:border-[#059669]'
      }`}
    >
      <Handle type="target" position={Position.Top} className="!bg-[#059669] !w-2.5 !h-2.5" />

      <div className="flex items-center justify-between gap-1 mb-1.5">
        <div className="flex items-center gap-1 text-[10px] font-bold text-[#059669]">
          <Search className="w-3 h-3" />
          <span>Evidence ({data.technique_id || 'TTP'})</span>
        </div>
        <span className="text-[10px] font-mono font-bold text-[#183D3D]">{confPct}%</span>
      </div>

      <p className="text-[11px] text-[#5C8374] italic line-clamp-2 leading-relaxed">
        "{data.evidence_text || 'Report evidence excerpt'}"
      </p>

      <Handle type="source" position={Position.Bottom} className="!bg-[#059669] !w-2.5 !h-2.5" />
    </div>
  );
});

export const MalwareNode = memo(({ data, selected }) => {
  return (
    <div
      className={`px-3 py-2 rounded-xl bg-[#581c87] text-white shadow-md border transition-all duration-300 min-w-[150px] max-w-[200px] ${
        selected ? 'border-[#c084fc] ring-4 ring-[#c084fc]/30 scale-105' : 'border-[#7e22ce] hover:border-white'
      }`}
    >
      <Handle type="target" position={Position.Top} className="!bg-[#c084fc] !w-2.5 !h-2.5" />
      <div className="flex items-center gap-2">
        <Binary className="w-3.5 h-3.5 text-[#c084fc]" />
        <div className="min-w-0">
          <span className="text-[9px] uppercase font-bold text-[#e9d5ff]">Malware / Tool</span>
          <h5 className="text-xs font-bold text-white truncate">{data.label || data.name}</h5>
        </div>
      </div>
      <Handle type="source" position={Position.Bottom} className="!bg-[#c084fc] !w-2.5 !h-2.5" />
    </div>
  );
});

export const VulnerabilityNode = memo(({ data, selected }) => {
  return (
    <div
      className={`px-3 py-2 rounded-xl bg-[#7f1d1d] text-white shadow-md border transition-all duration-300 min-w-[150px] ${
        selected ? 'border-[#f87171] ring-4 ring-[#f87171]/30 scale-105' : 'border-[#b91c1c] hover:border-white'
      }`}
    >
      <Handle type="target" position={Position.Top} className="!bg-[#f87171] !w-2.5 !h-2.5" />
      <div className="flex items-center gap-2">
        <AlertTriangle className="w-3.5 h-3.5 text-[#f87171]" />
        <div>
          <span className="text-[9px] uppercase font-bold text-red-200">Vulnerability</span>
          <h5 className="text-xs font-bold font-mono text-white">{data.label || data.cve_id}</h5>
        </div>
      </div>
      <Handle type="source" position={Position.Bottom} className="!bg-[#f87171] !w-2.5 !h-2.5" />
    </div>
  );
});

export const nodeTypes = {
  CTIReport: CTIReportNode,
  ThreatActor: ThreatActorNode,
  Technique: TechniqueNode,
  Evidence: EvidenceNode,
  Malware: MalwareNode,
  Tool: MalwareNode,
  Vulnerability: VulnerabilityNode,
};
