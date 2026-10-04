import React from 'react';
import {
  FileText,
  Activity,
  Fingerprint,
  Link2,
  GitBranch,
  Network,
  Sparkles,
  AlertTriangle,
  MessageSquare,
  ShieldCheck,
  Share2,
  Binary
} from 'lucide-react';
import { Badge } from '../ui/Badge';
import { EpistemicBadge } from '../ui/EpistemicBadge';

export function Sidebar({ currentScreen, onNavigate, sessionActive, currentJobId, onOpenCommandPalette }) {
  const navItems = [
    { id: 'upload', label: 'Upload & Ingest Dossier', icon: FileText, active: currentScreen === 'upload' },
    { id: 'processing', label: 'Pipeline Monitor', icon: Activity, active: currentScreen === 'processing', disabled: !sessionActive },
    { id: 'analysis', label: 'Investigation Dossier', icon: ShieldCheck, active: currentScreen === 'analysis', disabled: !sessionActive },
    { id: 'chat', label: 'Analyst Copilot (RAG)', icon: MessageSquare, active: currentScreen === 'chat' },
    { id: 'reliability', label: 'Model Reliability (ECE)', icon: Activity, active: currentScreen === 'reliability' },
  ];

  return (
    <aside className="w-68 border-r border-[#c0c9be] bg-surface-container-low p-4 flex flex-col justify-between hidden lg:flex min-h-[calc(100vh-4rem)]">
      <div className="space-y-6">
        {/* Navigation Section */}
        <div className="space-y-1">
          <p className="px-3 text-[11px] font-bold uppercase tracking-wider text-muted font-mono mb-2">
            Investigation Modules
          </p>
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                onClick={() => !item.disabled && onNavigate(item.id)}
                disabled={item.disabled}
                className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-xs font-semibold transition-all ${
                  item.active
                    ? 'bg-primary text-white shadow-sm'
                    : item.disabled
                    ? 'text-muted/40 cursor-not-allowed'
                    : 'text-on-surface hover:bg-surface-container hover:text-primary'
                }`}
              >
                <div className="flex items-center gap-2.5">
                  <Icon className="w-4 h-4" />
                  <span>{item.label}</span>
                </div>
                {item.id === 'upload' && <span className="text-[10px] opacity-70 font-mono">Step 1</span>}
                {item.id === 'reliability' && (
                  <span className="text-[9px] font-mono font-bold bg-[#b1f2be] text-on-primary-fixed-variant px-1.5 py-0.5 rounded">
                    ECE 0.2%
                  </span>
                )}
                {item.id === 'processing' && sessionActive && (
                  <span className="w-2 h-2 rounded-full bg-[#238636] animate-ping" />
                )}
              </button>
            );
          })}
        </div>

        {/* Active Session Info */}
        {currentJobId && (
          <div className="p-3 rounded-lg bg-white border border-[#c0c9be] space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-bold uppercase tracking-wider text-muted font-mono">
                Active Dossier
              </span>
              <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-secondary-container text-on-secondary-container font-semibold">
                ISOLATED
              </span>
            </div>
            <p className="text-xs font-mono text-primary truncate font-medium">
              {currentJobId}
            </p>
          </div>
        )}

        {/* Stitch Tri-Phase Cognitive Framework */}
        <div className="space-y-2">
          <p className="px-3 text-[11px] font-bold uppercase tracking-wider text-muted font-mono">
            Analytical Workflow
          </p>
          <div className="p-3 rounded-lg bg-white border border-[#c0c9be] space-y-2 text-xs text-on-surface">
            <div className="flex items-center gap-2">
              <span className="w-5 h-5 rounded bg-surface-container text-primary flex items-center justify-center font-bold text-[10px] font-mono">
                1
              </span>
              <div>
                <span className="font-bold text-[11px] block text-primary">WHAT (Evidence)</span>
                <span className="text-[10px] text-muted">MITRE Mapping & Observable Telemetry</span>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <span className="w-5 h-5 rounded bg-surface-container text-primary flex items-center justify-center font-bold text-[10px] font-mono">
                2
              </span>
              <div>
                <span className="font-bold text-[11px] block text-primary">WHY (Attribution)</span>
                <span className="text-[10px] text-muted">Rarity Fingerprinting & Causal Path</span>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <span className="w-5 h-5 rounded bg-surface-container text-primary flex items-center justify-center font-bold text-[10px] font-mono">
                3
              </span>
              <div>
                <span className="font-bold text-[11px] block text-primary">NOW WHAT (Response)</span>
                <span className="text-[10px] text-muted">Risk Prioritization & STIX/Sigma Export</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Epistemic Evidence Legend */}
      <div className="p-3 rounded-lg bg-white border border-[#c0c9be] space-y-2">
        <span className="text-[10px] font-bold uppercase tracking-wider text-muted font-mono block">
          Epistemic Certainty Tiers
        </span>
        <div className="flex flex-col gap-1.5">
          <EpistemicBadge tier="OBSERVED" size="sm" />
          <EpistemicBadge tier="RECONSTRUCTED" size="sm" />
          <EpistemicBadge tier="PREDICTED" size="sm" />
          <EpistemicBadge tier="INSUFFICIENT_EVIDENCE" size="sm" />
        </div>
      </div>
    </aside>
  );
}
