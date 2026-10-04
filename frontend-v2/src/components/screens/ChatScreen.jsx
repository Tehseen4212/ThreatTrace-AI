import React from 'react';
import { AnalystChatPanel } from '../chat/AnalystChatPanel';
import { Sparkles, ShieldCheck, Database, BookOpen, Layers } from 'lucide-react';
import { Badge } from '../ui/Badge';

export function ChatScreen() {
  return (
    <div className="space-y-6">
      {/* Top Header Card */}
      <div className="bg-linear-to-r from-[#183D3D] to-[#040D12] text-white p-6 rounded-2xl shadow-sm border border-[#040D12]/30 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2">
            <span className="p-1.5 rounded-lg bg-[#52C97A]/20 text-[#52C97A] border border-[#52C97A]/30">
              <Sparkles className="w-5 h-5" />
            </span>
            <h1 className="text-xl font-extrabold tracking-tight">AI Analyst Intelligence Assistant</h1>
            <Badge variant="success" className="text-[10px] font-mono font-bold">
              Citation-Mandatory RAG
            </Badge>
          </div>
          <p className="text-xs text-[#D9E7E3]/80 max-w-2xl">
            Query across indexed CTI reports and the full MITRE ATT&CK Enterprise taxonomy.
            Every claim requires verified source chunk citations, active intelligence freshness evaluation,
            and hallucination refusal guardrails.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <div className="bg-white/10 px-3 py-2 rounded-xl border border-white/10 text-xs">
            <p className="text-[10px] uppercase font-bold text-[#52C97A]">Anti-Hallucination Gating</p>
            <p className="font-mono font-bold text-white">Cosine + Entity Grounding</p>
          </div>
        </div>
      </div>

      {/* Main Chat Panel Container */}
      <AnalystChatPanel />
    </div>
  );
}
