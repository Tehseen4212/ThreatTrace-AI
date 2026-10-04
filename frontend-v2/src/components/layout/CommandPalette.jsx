import React, { useState, useEffect, useRef } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import {
  Search,
  Command,
  UploadCloud,
  Activity,
  BarChart2,
  Sparkles,
  ShieldCheck,
  AlertTriangle,
  GitBranch,
  Fingerprint,
  Link2,
  Network,
  Share2,
  FileCode2,
  ArrowRight,
  Database,
  X
} from 'lucide-react';

export function CommandPalette({
  isOpen,
  onClose,
  onNavigate,
  onSelectTab,
  onLoadDemoReport
}) {
  const [query, setQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const inputRef = useRef(null);

  const COMMAND_ITEMS = [
    // Workflow Navigation
    { id: 'nav-upload', group: 'Navigation', label: 'Go to Ingest Report', icon: UploadCloud, action: () => onNavigate('upload') },
    { id: 'nav-analysis', group: 'Navigation', label: 'Go to Report Analysis', icon: BarChart2, action: () => onNavigate('analysis') },
    { id: 'nav-chat', group: 'Navigation', label: 'Go to AI Copilot (RAG)', icon: Sparkles, action: () => onNavigate('chat') },
    { id: 'nav-reliability', group: 'Navigation', label: 'Go to Reliability & Calibration', icon: Activity, action: () => onNavigate('reliability') },

    // Analysis Tabs
    { id: 'tab-novelty', group: 'Analysis View', label: 'Open Novel Behaviours & Investigation (Phase 13)', icon: Sparkles, action: () => { onNavigate('analysis'); onSelectTab?.('novelty'); } },
    { id: 'tab-risk', group: 'Analysis View', label: 'Open Vulnerability Risk (KEV/EPSS)', icon: AlertTriangle, action: () => { onNavigate('analysis'); onSelectTab?.('risk'); } },
    { id: 'tab-path', group: 'Analysis View', label: 'Open Attack Path & Timeline', icon: GitBranch, action: () => { onNavigate('analysis'); onSelectTab?.('attack-path'); } },
    { id: 'tab-pred', group: 'Analysis View', label: 'Open Predicted Next Steps', icon: Sparkles, action: () => { onNavigate('analysis'); onSelectTab?.('predictions'); } },
    { id: 'tab-corr', group: 'Analysis View', label: 'Open Linked Reports (Campaign Discovery)', icon: Link2, action: () => { onNavigate('analysis'); onSelectTab?.('linked-reports'); } },
    { id: 'tab-attr', group: 'Analysis View', label: 'Open Attribution & Fingerprints', icon: Fingerprint, action: () => { onNavigate('analysis'); onSelectTab?.('attribution'); } },
    { id: 'tab-graph', group: 'Analysis View', label: 'Open Knowledge Graph (2D/3D)', icon: Network, action: () => { onNavigate('analysis'); onSelectTab?.('graph'); } },
    { id: 'tab-exports', group: 'Analysis View', label: 'Open Exports & Interoperability (STIX/Sigma)', icon: Share2, action: () => { onNavigate('analysis'); onSelectTab?.('exports'); } },

    // Demo Actions
    { id: 'act-demo', group: 'Demo Actions', label: 'Load Multi-Actor Attribution Demo Case', icon: ShieldCheck, action: () => onLoadDemoReport?.() },
    { id: 'act-copilot-ps', group: 'AI Copilot', label: 'Ask Copilot: PowerShell Execution TTPs', icon: Sparkles, action: () => { onNavigate('chat'); } },
    { id: 'act-copilot-sigma', group: 'AI Copilot', label: 'Ask Copilot: Draft Sigma Rule for T1059', icon: FileCode2, action: () => { onNavigate('chat'); } }
  ];

  const filteredItems = COMMAND_ITEMS.filter((item) =>
    item.label.toLowerCase().includes(query.toLowerCase()) ||
    item.group.toLowerCase().includes(query.toLowerCase())
  );

  useEffect(() => {
    if (isOpen) {
      setQuery('');
      setSelectedIndex(0);
      setTimeout(() => inputRef.current?.focus(), 50);
    }
  }, [isOpen]);

  useEffect(() => {
    const handleKeyDown = (e) => {
      if (!isOpen) return;

      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        setSelectedIndex((prev) => (prev + 1) % Math.max(filteredItems.length, 1));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setSelectedIndex((prev) => (prev - 1 + filteredItems.length) % Math.max(filteredItems.length, 1));
      } else if (e.key === 'Enter') {
        e.preventDefault();
        if (filteredItems[selectedIndex]) {
          filteredItems[selectedIndex].action();
          onClose();
        }
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, selectedIndex, filteredItems, onClose]);

  return (
    <AnimatePresence>
      {isOpen && (
        <div className="fixed inset-0 z-50 flex items-start justify-center pt-20 px-4">
          {/* Backdrop */}
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={onClose}
            className="fixed inset-0 bg-[#040D12]/70 backdrop-blur-sm"
          />

          {/* Modal Container */}
          <motion.div
            initial={{ opacity: 0, scale: 0.95, y: -20 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.95, y: -20 }}
            transition={{ duration: 0.15, ease: 'easeOut' }}
            className="relative w-full max-w-xl bg-[#040D12] border border-[#183D3D] rounded-2xl shadow-2xl overflow-hidden z-10 text-white"
          >
            {/* Search Input Bar */}
            <div className="flex items-center px-4 py-3.5 border-b border-[#183D3D] bg-white/5">
              <Search className="w-5 h-5 text-[#52C97A] mr-3 shrink-0" />
              <input
                ref={inputRef}
                type="text"
                value={query}
                onChange={(e) => {
                  setQuery(e.target.value);
                  setSelectedIndex(0);
                }}
                placeholder="Type a command, search screens, or jump to analysis tab..."
                className="w-full bg-transparent text-sm text-white placeholder-white/40 focus:outline-hidden font-sans"
              />
              <div className="flex items-center gap-1.5 shrink-0 ml-2">
                <kbd className="px-1.5 py-0.5 text-[10px] font-mono bg-white/10 text-white/70 rounded border border-white/10">
                  ESC
                </kbd>
              </div>
            </div>

            {/* Results List */}
            <div className="max-h-80 overflow-y-auto p-2 space-y-1">
              {filteredItems.length > 0 ? (
                filteredItems.map((item, idx) => {
                  const Icon = item.icon;
                  const isSelected = idx === selectedIndex;
                  return (
                    <button
                      key={item.id}
                      onClick={() => {
                        item.action();
                        onClose();
                      }}
                      onMouseEnter={() => setSelectedIndex(idx)}
                      className={`w-full flex items-center justify-between px-3 py-2.5 rounded-xl text-xs transition-all ${
                        isSelected
                          ? 'bg-[#183D3D] text-[#52C97A] border border-[#52C97A]/40'
                          : 'text-white/80 hover:bg-white/5 border border-transparent'
                      }`}
                    >
                      <div className="flex items-center gap-3">
                        <div className={`p-1.5 rounded-lg ${isSelected ? 'bg-[#52C97A]/20 text-[#52C97A]' : 'bg-white/10 text-white/60'}`}>
                          <Icon className="w-4 h-4" />
                        </div>
                        <div className="text-left">
                          <p className={`font-semibold ${isSelected ? 'text-white' : 'text-white/90'}`}>
                            {item.label}
                          </p>
                          <span className="text-[10px] text-white/50">{item.group}</span>
                        </div>
                      </div>
                      {isSelected && (
                        <div className="flex items-center gap-1 text-[11px] font-mono text-[#52C97A]">
                          <span>Enter</span>
                          <ArrowRight className="w-3.5 h-3.5" />
                        </div>
                      )}
                    </button>
                  );
                })
              ) : (
                <div className="py-8 text-center text-xs text-white/50">
                  No commands matching "{query}"
                </div>
              )}
            </div>

            {/* Footer Bar */}
            <div className="px-4 py-2 bg-black/40 border-t border-white/5 flex items-center justify-between text-[11px] text-white/40">
              <div className="flex items-center gap-2">
                <span>Navigate: <kbd className="font-mono text-white/60">↑</kbd> <kbd className="font-mono text-white/60">↓</kbd></span>
                <span>•</span>
                <span>Select: <kbd className="font-mono text-white/60">↵</kbd></span>
              </div>
              <span>ThreatTrace AI Command Center</span>
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
