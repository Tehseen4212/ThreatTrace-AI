import React, { useEffect, useState } from 'react';
import { Shield, Search, Terminal, Activity, RefreshCw, Sparkles } from 'lucide-react';
import { Badge } from '../ui/Badge';
import { Button } from '../ui/Button';

export function Navbar({ currentScreen, onNavigate, sessionActive, onOpenCommandPalette }) {
  const [systemStatus, setSystemStatus] = useState('checking');

  useEffect(() => {
    fetch('/api/status')
      .then((res) => res.json())
      .then((data) => {
        if (data.status === 'ready') setSystemStatus('ready');
        else setSystemStatus('degraded');
      })
      .catch(() => setSystemStatus('offline'));
  }, []);

  return (
    <header className="sticky top-0 z-50 w-full border-b border-[#c0c9be] bg-surface-container-low/95 backdrop-blur shadow-[0_1px_4px_rgba(0,0,0,0.03)]">
      <div className="max-w-7xl mx-auto flex h-16 items-center justify-between px-4 sm:px-6 lg:px-8">
        {/* Brand Logo */}
        <div className="flex items-center gap-3 cursor-pointer group" onClick={() => onNavigate('upload')}>
          <div className="w-9 h-9 rounded-lg bg-primary flex items-center justify-center text-white shadow-sm group-hover:bg-primary-container transition-colors">
            <Shield className="w-5 h-5 text-secondary-container" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-base font-bold tracking-tight text-on-surface font-headline">ThreatTrace</span>
              <span className="text-[10px] font-mono font-bold uppercase tracking-widest bg-secondary-container text-on-secondary-container px-2 py-0.5 rounded border border-[#c0c9be]">
                AI CTI
              </span>
            </div>
            <p className="text-[11px] text-muted hidden sm:block font-mono">
              Precision Threat Intelligence Platform
            </p>
          </div>
        </div>

        {/* Stepper Navigation */}
        <nav className="flex items-center gap-1 sm:gap-2">
          <button
            onClick={() => onNavigate('upload')}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all ${
              currentScreen === 'upload'
                ? 'bg-primary text-white shadow-sm'
                : 'text-on-surface-variant hover:text-on-surface hover:bg-surface-container'
            }`}
          >
            1. Ingest Dossier
          </button>

          <span className="text-[#c0c9be] text-xs">/</span>

          <button
            onClick={() => sessionActive && onNavigate('processing')}
            disabled={!sessionActive}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all ${
              currentScreen === 'processing'
                ? 'bg-primary text-white shadow-sm'
                : sessionActive
                ? 'text-on-surface-variant hover:text-on-surface hover:bg-surface-container'
                : 'text-[#c0c9be] cursor-not-allowed'
            }`}
          >
            2. Pipeline
          </button>

          <span className="text-[#c0c9be] text-xs">/</span>

          <button
            onClick={() => sessionActive && onNavigate('analysis')}
            disabled={!sessionActive}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all ${
              currentScreen === 'analysis'
                ? 'bg-primary text-white shadow-sm'
                : sessionActive
                ? 'text-on-surface-variant hover:text-on-surface hover:bg-surface-container'
                : 'text-[#c0c9be] cursor-not-allowed'
            }`}
          >
            3. Investigation
          </button>

          <span className="text-[#c0c9be] text-xs">/</span>

          <button
            onClick={() => onNavigate('chat')}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all flex items-center gap-1.5 ${
              currentScreen === 'chat'
                ? 'bg-primary text-white shadow-sm'
                : 'text-on-surface-variant hover:text-on-surface hover:bg-surface-container'
            }`}
          >
            <Sparkles className="w-3 h-3 text-secondary" />
            <span>Analyst Copilot</span>
          </button>

          <span className="text-[#c0c9be] text-xs">/</span>

          <button
            onClick={() => onNavigate('reliability')}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all ${
              currentScreen === 'reliability'
                ? 'bg-primary text-white shadow-sm'
                : 'text-on-surface-variant hover:text-on-surface hover:bg-surface-container'
            }`}
          >
            4. Reliability (ECE)
          </button>
        </nav>

        {/* Right Status Indicator */}
        <div className="flex items-center gap-3">
          <div className="hidden lg:flex items-center gap-2 px-2.5 py-1 rounded-full bg-surface-container border border-[#c0c9be]">
            <span
              className={`w-2 h-2 rounded-full ${
                systemStatus === 'ready'
                  ? 'bg-[#238636] animate-pulse'
                  : systemStatus === 'checking'
                  ? 'bg-[#B7791F]'
                  : 'bg-[#C53030]'
              }`}
            />
            <span className="text-[11px] font-mono text-on-surface">
              {systemStatus === 'ready' ? 'API CONNECTED' : systemStatus === 'checking' ? 'CONNECTING...' : 'OFFLINE'}
            </span>
          </div>

          <button
            onClick={onOpenCommandPalette}
            className="hidden sm:flex items-center gap-2 px-2.5 py-1 text-xs font-medium text-muted bg-white hover:bg-surface-container border border-[#c0c9be] rounded-lg transition-colors shadow-xs"
            title="Open Quick Navigator (⌘K)"
          >
            <Search className="w-3.5 h-3.5 text-primary" />
            <kbd className="text-[10px] font-mono font-bold text-primary">⌘K</kbd>
          </button>
        </div>
      </div>
    </header>
  );
}
