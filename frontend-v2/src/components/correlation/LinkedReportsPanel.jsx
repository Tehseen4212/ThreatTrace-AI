import React, { useState, useEffect } from 'react';
import {
  Link2,
  GitCompare,
  Sparkles,
  ShieldCheck,
  AlertCircle,
  ExternalLink,
  ChevronDown,
  ChevronUp,
  Cpu,
  Layers,
  Bug,
  Building2,
  Globe2,
  Calendar,
  ArrowRight,
  Info,
  RefreshCw,
  Maximize2,
  X,
  Search
} from 'lucide-react';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '../ui/Card';
import { Badge } from '../ui/Badge';
import { Button } from '../ui/Button';

// Magic UI Animated Beam Component connecting two cards
function AnimatedConnectingBeam({ activeIndex = 0 }) {
  return (
    <div className="relative w-full h-24 my-2 overflow-hidden rounded-xl bg-gradient-to-r from-[#040D12] via-[#183D3D]/40 to-[#040D12] border border-[#183D3D]/50 flex items-center justify-between px-8">
      {/* Background Grid Pattern */}
      <div
        className="absolute inset-0 opacity-10"
        style={{
          backgroundImage: 'radial-gradient(#4FBE8D 1px, transparent 1px)',
          backgroundSize: '16px 16px'
        }}
      />

      {/* Source Node (Current Analyzed Report) */}
      <div className="relative z-10 flex items-center gap-3 bg-[#040D12]/90 border border-[#4FBE8D]/60 rounded-xl px-4 py-2.5 shadow-[0_0_15px_rgba(79,190,141,0.25)]">
        <div className="w-3 h-3 rounded-full bg-[#4FBE8D] animate-ping" />
        <div>
          <span className="text-[10px] uppercase tracking-wider font-semibold text-[#5C8374] block">Current Analysis</span>
          <span className="text-xs font-bold text-white">Target CTI Report</span>
        </div>
      </div>

      {/* Animated SVG Laser/Beam */}
      <svg className="absolute inset-0 w-full h-full pointer-events-none" preserveAspectRatio="none" viewBox="0 0 400 100">
        <defs>
          <linearGradient id="beamGradient" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#4FBE8D" stopOpacity="0.1" />
            <stop offset="50%" stopColor="#52C97A" stopOpacity="1" />
            <stop offset="100%" stopColor="#06b6d4" stopOpacity="0.2" />
          </linearGradient>
          <linearGradient id="pulseGlow" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#4FBE8D" stopOpacity="0" />
            <stop offset="50%" stopColor="#ffffff" stopOpacity="0.9" />
            <stop offset="100%" stopColor="#06b6d4" stopOpacity="0" />
          </linearGradient>
        </defs>

        {/* Base Static Track */}
        <path
          d="M 140 50 C 200 20, 220 80, 280 50"
          stroke="#183D3D"
          strokeWidth="3"
          fill="none"
          strokeDasharray="4 4"
        />

        {/* Dynamic Animated Pulse */}
        <path
          d="M 140 50 C 200 20, 220 80, 280 50"
          stroke="url(#beamGradient)"
          strokeWidth="3.5"
          fill="none"
          strokeLinecap="round"
          className="animate-pulse"
        />
      </svg>

      {/* Target Node (Correlated Report Nexus) */}
      <div className="relative z-10 flex items-center gap-3 bg-[#040D12]/90 border border-[#06b6d4]/60 rounded-xl px-4 py-2.5 shadow-[0_0_15px_rgba(6,182,212,0.25)]">
        <div>
          <span className="text-[10px] uppercase tracking-wider font-semibold text-[#5C8374] block">Discovered Campaign</span>
          <span className="text-xs font-bold text-white">Correlated Corpus Match</span>
        </div>
        <div className="w-3 h-3 rounded-full bg-[#06b6d4] animate-pulse" />
      </div>
    </div>
  );
}

// Side-by-Side Report Compare Modal
function ReportCompareModal({ isOpen, onClose, targetReport, candidateMatch }) {
  if (!isOpen || !candidateMatch) return null;

  const targetTechs = targetReport?.attack_techniques || [];
  const driverTechs = candidateMatch?.driver_techniques || [];
  const driverIds = new Set(driverTechs.map((d) => d.technique_id));

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-sm animate-fadeIn">
      <div className="bg-white rounded-2xl max-w-5xl w-full max-h-[90vh] flex flex-col shadow-2xl border border-[#D9E7E3] overflow-hidden">
        {/* Modal Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-[#D9E7E3] bg-[#040D12] text-white">
          <div className="flex items-center gap-3">
            <GitCompare className="w-5 h-5 text-[#4FBE8D]" />
            <div>
              <h2 className="text-lg font-bold">Side-by-Side Campaign Comparison</h2>
              <p className="text-xs text-[#5C8374]">
                Cross-report behavioral & entity alignment ({candidateMatch.composite_percentage}% match)
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-white/10 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Modal Content Split View */}
        <div className="p-6 overflow-y-auto grid grid-cols-1 md:grid-cols-2 gap-6 bg-[#EEF5F3]/50 flex-1">
          {/* Left Column: Target Report */}
          <div className="space-y-4">
            <div className="p-4 rounded-xl bg-white border border-[#D9E7E3] shadow-sm">
              <Badge variant="default" className="mb-2">Target Report</Badge>
              <h3 className="text-base font-bold text-[#040D12] leading-tight">
                {targetReport?.report_title || targetReport?.source_name || 'Current Analyzed Report'}
              </h3>
              <p className="text-xs text-[#5C8374] mt-1">
                Org: {targetReport?.source_organization || targetReport?.source_name || 'Analyzed CTI Document'}
              </p>
            </div>

            <div className="p-4 rounded-xl bg-white border border-[#D9E7E3] shadow-sm space-y-3">
              <h4 className="text-xs font-bold text-[#183D3D] uppercase tracking-wider">
                Extracted Techniques ({targetTechs.length})
              </h4>
              <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
                {targetTechs.map((t, idx) => {
                  const isShared = driverIds.has(t.technique_id);
                  return (
                    <div
                      key={idx}
                      className={`p-2.5 rounded-lg border text-xs transition-all ${
                        isShared
                          ? 'bg-[#E8F8F0] border-[#4FBE8D] font-semibold text-[#040D12]'
                          : 'bg-[#F9FBFA] border-[#E2ECE9] text-[#5C8374]'
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <code>{t.technique_id}</code>
                        {isShared && (
                          <Badge variant="success" className="text-[10px] py-0 px-1.5">
                            Shared Driver
                          </Badge>
                        )}
                      </div>
                      <p className="mt-0.5 text-xs text-[#040D12]">{t.technique_name}</p>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Right Column: Correlated Candidate Report */}
          <div className="space-y-4">
            <div className="p-4 rounded-xl bg-white border border-[#D9E7E3] shadow-sm">
              <div className="flex items-center justify-between mb-2">
                <Badge variant={candidateMatch.badge_variant}>{candidateMatch.badge_label}</Badge>
                <span className="text-sm font-bold text-[#059669]">{candidateMatch.composite_percentage}% Match</span>
              </div>
              <h3 className="text-base font-bold text-[#040D12] leading-tight">
                {candidateMatch.candidate_report_title}
              </h3>
              <p className="text-xs text-[#5C8374] mt-1">
                Source: {candidateMatch.candidate_source_org} • {candidateMatch.candidate_publication_date || 'Cataloged'}
              </p>
            </div>

            <div className="p-4 rounded-xl bg-white border border-[#D9E7E3] shadow-sm space-y-3">
              <h4 className="text-xs font-bold text-[#183D3D] uppercase tracking-wider">
                Overlapping Drivers ({driverTechs.length})
              </h4>
              <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
                {driverTechs.map((d, idx) => (
                  <div
                    key={idx}
                    className="p-2.5 rounded-lg bg-[#E8F8F0] border border-[#4FBE8D] text-xs space-y-1"
                  >
                    <div className="flex items-center justify-between">
                      <code className="font-bold text-[#183D3D]">{d.technique_id}</code>
                      <Badge
                        variant="secondary"
                        className="text-[10px] py-0 px-1.5 font-bold"
                        style={{ color: d.badge_color, borderColor: d.badge_color }}
                      >
                        {d.rarity_label}
                      </Badge>
                    </div>
                    <p className="text-xs text-[#040D12] font-semibold">{d.name}</p>
                    <div className="flex items-center justify-between text-[11px] text-[#5C8374]">
                      <span>IDF Rarity Weight: {d.rarity_weight}</span>
                      <span className="font-bold text-[#183D3D]">{d.contribution_percentage}% contribution</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>

        {/* Modal Footer */}
        <div className="px-6 py-4 border-t border-[#D9E7E3] bg-white flex items-center justify-between">
          <p className="text-xs text-[#5C8374]">
            Probabilistic correlation computed via rarity-weighted TF-IDF vector space model.
          </p>
          <Button variant="outline" size="sm" onClick={onClose}>
            Close Inspection
          </Button>
        </div>
      </div>
    </div>
  );
}

export function LinkedReportsPanel({ reportData }) {
  const [correlations, setCorrelations] = useState(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState(null);
  const [expandedIndex, setExpandedIndex] = useState(0); // auto-expand top match
  const [comparingMatch, setComparingMatch] = useState(null);

  const report = reportData?.report || {};
  const jobId = reportData?.job_id || report.job_id;

  const fetchCorrelations = async () => {
    setIsLoading(true);
    setError(null);
    try {
      let data = null;
      if (jobId) {
        const resp = await fetch(`/api/correlate/${jobId}`);
        if (resp.ok) {
          data = await resp.json();
          setCorrelations(data.correlation);
          return;
        }
      }

      // Fallback: POST /api/correlate/match with report JSON
      const resp = await fetch('/api/correlate/match', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ report, top_k: 5, threshold: 0.22 })
      });

      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      data = await resp.json();
      setCorrelations(data.correlation);
    } catch (err) {
      setError(err.message || 'Failed to load cross-report correlations.');
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    if (report?.correlation) {
      setCorrelations(report.correlation);
    } else {
      fetchCorrelations();
    }
  }, [reportData]);

  const matches = correlations?.correlated_reports || [];
  const hiddenLinksCount = correlations?.hidden_links_count || 0;
  const confirmingCount = correlations?.confirming_links_count || 0;

  return (
    <div className="space-y-6 animate-fadeIn">
      {/* Magic UI Animated Connecting Beam Visual */}
      <AnimatedConnectingBeam activeIndex={expandedIndex} />

      {/* Main Container Card */}
      <Card className="bg-white border-[#D9E7E3] shadow-sm">
        <CardHeader className="pb-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <div className="flex items-center gap-2 mb-1">
                <Link2 className="w-5 h-5 text-[#183D3D]" />
                <CardTitle className="text-xl font-bold text-[#040D12]">
                  Cross-Report Campaign Correlation & Hidden Links
                </CardTitle>
              </div>
              <CardDescription>
                Automated multi-entity nexus detection across disparate CTI reports using rarity-weighted TTP fingerprints
              </CardDescription>
            </div>

            <div className="flex items-center gap-2">
              <Button
                variant="outline"
                size="sm"
                onClick={fetchCorrelations}
                isLoading={isLoading}
                icon={RefreshCw}
              >
                Re-Correlate
              </Button>
            </div>
          </div>
        </CardHeader>

        <CardContent className="space-y-6">
          {/* Summary Metric Banners */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div className="p-4 rounded-xl bg-[#EEF5F3] border border-[#D9E7E3] flex items-center gap-3">
              <div className="w-10 h-10 rounded-lg bg-[#183D3D] text-[#4FBE8D] flex items-center justify-center font-bold text-lg">
                {matches.length}
              </div>
              <div>
                <span className="text-xs uppercase font-semibold text-[#5C8374]">Correlated Reports</span>
                <p className="text-sm font-bold text-[#040D12]">
                  {matches.length > 0 ? 'Statistically Significant' : 'None Above Threshold'}
                </p>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-[#E8F8F0] border border-[#4FBE8D]/40 flex items-center gap-3">
              <div className="w-10 h-10 rounded-lg bg-[#059669] text-white flex items-center justify-center">
                <Sparkles className="w-5 h-5" />
              </div>
              <div>
                <span className="text-xs uppercase font-semibold text-[#059669]">Hidden Campaign Links</span>
                <p className="text-sm font-bold text-[#040D12]">
                  {hiddenLinksCount} Discovered Nexus
                </p>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] flex items-center gap-3">
              <div className="w-10 h-10 rounded-lg bg-[#2563EB] text-white flex items-center justify-center">
                <ShieldCheck className="w-5 h-5" />
              </div>
              <div>
                <span className="text-xs uppercase font-semibold text-[#2563EB]">Confirming Attribution</span>
                <p className="text-sm font-bold text-[#040D12]">
                  {confirmingCount} Verified Links
                </p>
              </div>
            </div>
          </div>

          {/* Narrative Summary Alert Box */}
          {correlations?.summary && (
            <div className="p-4 rounded-xl bg-gradient-to-r from-[#040D12] to-[#183D3D] text-white border border-[#5C8374]/30 flex items-start gap-3 shadow-md">
              <Info className="w-5 h-5 text-[#4FBE8D] flex-shrink-0 mt-0.5" />
              <div className="text-xs leading-relaxed space-y-1">
                <span className="font-bold text-[#4FBE8D] uppercase tracking-wider text-[11px] block">
                  Analyst Campaign Correlation Verdict
                </span>
                <p>{correlations.summary}</p>
              </div>
            </div>
          )}

          {/* Matches List or Empty State */}
          {isLoading ? (
            <div className="p-12 text-center text-sm text-[#5C8374] space-y-3">
              <RefreshCw className="w-6 h-6 animate-spin mx-auto text-[#183D3D]" />
              <p>Evaluating rarity-weighted cosine vectors across system corpus...</p>
            </div>
          ) : matches.length === 0 ? (
            <div className="p-8 rounded-xl bg-[#F9FBFA] border border-[#D9E7E3] text-center space-y-3">
              <AlertCircle className="w-8 h-8 text-[#5C8374] mx-auto" />
              <h4 className="text-base font-bold text-[#040D12]">No Correlated Reports Exceeding Threshold</h4>
              <p className="text-xs text-[#5C8374] max-w-lg mx-auto leading-relaxed">
                The extracted TTPs and entities from this document do not share sufficient rarity-weighted distinctiveness
                with cataloged campaign reports. Weak or purely commodity technique overlaps are intentionally suppressed.
              </p>
            </div>
          ) : (
            <div className="space-y-4">
              {matches.map((match, idx) => {
                const isExpanded = expandedIndex === idx;
                const subScores = match.sub_scores || {};
                const sharedEnts = match.shared_entities || {};

                return (
                  <div
                    key={idx}
                    className={`rounded-xl border transition-all duration-300 overflow-hidden ${
                      match.is_hidden_link
                        ? 'border-[#4FBE8D] bg-gradient-to-b from-white to-[#F2FAF6] shadow-md'
                        : 'border-[#D9E7E3] bg-white hover:border-[#183D3D]'
                    }`}
                  >
                    {/* Header Row */}
                    <div className="p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
                      <div className="space-y-1.5 flex-1">
                        <div className="flex items-center gap-2 flex-wrap">
                          <Badge
                            variant={match.badge_variant}
                            className={`font-bold flex items-center gap-1.5 ${
                              match.is_hidden_link ? 'bg-[#059669] text-white shadow-sm' : ''
                            }`}
                          >
                            {match.is_hidden_link && <Sparkles className="w-3 h-3 text-yellow-300" />}
                            {match.badge_label}
                          </Badge>
                          <span className="text-xs font-mono text-[#5C8374]">
                            ID: {match.candidate_report_id || `CORR-${idx + 1}`}
                          </span>
                        </div>

                        <h3 className="text-base font-bold text-[#040D12]">
                          {match.candidate_report_title}
                        </h3>

                        <div className="flex items-center gap-3 text-xs text-[#5C8374] flex-wrap">
                          <span>Source: <strong className="text-[#040D12]">{match.candidate_source_org}</strong></span>
                          {match.candidate_publication_date && (
                            <span>Date: <strong className="text-[#040D12]">{match.candidate_publication_date}</strong></span>
                          )}
                          <span>Shared Techniques: <strong className="text-[#183D3D]">{match.overlapping_techniques_count}</strong></span>
                        </div>
                      </div>

                      {/* Tremor-Style Radial / Score Progress Box */}
                      <div className="flex items-center gap-4 flex-shrink-0">
                        <div className="text-right">
                          <span className="text-2xl font-extrabold text-[#040D12] block">
                            {match.composite_percentage}%
                          </span>
                          <span className="text-[10px] uppercase tracking-wider font-semibold text-[#5C8374]">
                            Composite Match
                          </span>
                        </div>

                        {/* Compare Side-by-Side Action Button */}
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => setComparingMatch(match)}
                          className="border-[#4FBE8D] text-[#183D3D] hover:bg-[#E8F8F0]"
                          icon={GitCompare}
                        >
                          Compare
                        </Button>

                        {/* Expand Details Toggle */}
                        <button
                          onClick={() => setExpandedIndex(isExpanded ? -1 : idx)}
                          className="p-2 rounded-lg text-[#5C8374] hover:bg-[#EEF5F3] transition-colors"
                        >
                          {isExpanded ? <ChevronUp className="w-5 h-5" /> : <ChevronDown className="w-5 h-5" />}
                        </button>
                      </div>
                    </div>

                    {/* Tremor-Style Multi-Signal Sub-Score Progress Track */}
                    <div className="px-5 pb-4">
                      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-2 border-t border-[#D9E7E3]/60">
                        <div>
                          <div className="flex justify-between text-[11px] font-semibold text-[#5C8374] mb-1">
                            <span>TTPs (55%)</span>
                            <span>{Math.round((subScores.technique_score || 0) * 100)}%</span>
                          </div>
                          <div className="h-1.5 w-full bg-[#E2ECE9] rounded-full overflow-hidden">
                            <div
                              className="h-full bg-[#059669] rounded-full transition-all duration-500"
                              style={{ width: `${Math.min(100, Math.round((subScores.technique_score || 0) * 100))}%` }}
                            />
                          </div>
                        </div>

                        <div>
                          <div className="flex justify-between text-[11px] font-semibold text-[#5C8374] mb-1">
                            <span>Malware (20%)</span>
                            <span>{Math.round((subScores.malware_score || 0) * 100)}%</span>
                          </div>
                          <div className="h-1.5 w-full bg-[#E2ECE9] rounded-full overflow-hidden">
                            <div
                              className="h-full bg-[#2563EB] rounded-full transition-all duration-500"
                              style={{ width: `${Math.min(100, Math.round((subScores.malware_score || 0) * 100))}%` }}
                            />
                          </div>
                        </div>

                        <div>
                          <div className="flex justify-between text-[11px] font-semibold text-[#5C8374] mb-1">
                            <span>CVEs (15%)</span>
                            <span>{Math.round((subScores.cve_score || 0) * 100)}%</span>
                          </div>
                          <div className="h-1.5 w-full bg-[#E2ECE9] rounded-full overflow-hidden">
                            <div
                              className="h-full bg-[#D97706] rounded-full transition-all duration-500"
                              style={{ width: `${Math.min(100, Math.round((subScores.cve_score || 0) * 100))}%` }}
                            />
                          </div>
                        </div>

                        <div>
                          <div className="flex justify-between text-[11px] font-semibold text-[#5C8374] mb-1">
                            <span>Sectors (10%)</span>
                            <span>{Math.round((subScores.target_score || 0) * 100)}%</span>
                          </div>
                          <div className="h-1.5 w-full bg-[#E2ECE9] rounded-full overflow-hidden">
                            <div
                              className="h-full bg-[#7C3AED] rounded-full transition-all duration-500"
                              style={{ width: `${Math.min(100, Math.round((subScores.target_score || 0) * 100))}%` }}
                            />
                          </div>
                        </div>
                      </div>
                    </div>

                    {/* Expandable Evidence Drawer */}
                    {isExpanded && (
                      <div className="p-5 border-t border-[#D9E7E3] bg-[#F9FBFA] space-y-4 animate-fadeIn">
                        {/* Analyst Narrative */}
                        <div className="p-3.5 rounded-lg bg-white border border-[#D9E7E3] text-xs text-[#040D12] leading-relaxed">
                          <strong className="text-[#183D3D] block mb-1">Correlation Evidence Assessment:</strong>
                          {match.analyst_explanation}
                        </div>

                        {/* Shared Entity Badges */}
                        <div className="flex flex-wrap items-center gap-2 text-xs">
                          <span className="font-bold text-[#5C8374]">Shared Nexus:</span>
                          {sharedEnts.shared_cves?.map((cve, i) => (
                            <Badge key={i} variant="danger" className="text-[11px]">
                              <Bug className="w-3 h-3 mr-1" />
                              {cve}
                            </Badge>
                          ))}
                          {sharedEnts.shared_malware?.map((m, i) => (
                            <Badge key={i} variant="info" className="text-[11px]">
                              <Cpu className="w-3 h-3 mr-1" />
                              {m}
                            </Badge>
                          ))}
                          {sharedEnts.shared_sectors?.map((s, i) => (
                            <Badge key={i} variant="secondary" className="text-[11px]">
                              <Building2 className="w-3 h-3 mr-1" />
                              {s}
                            </Badge>
                          ))}
                        </div>

                        {/* Driver Techniques Table */}
                        <div className="space-y-2">
                          <span className="text-xs font-bold text-[#183D3D] uppercase tracking-wider block">
                            Mathematical Driver Techniques
                          </span>
                          <div className="rounded-lg border border-[#D9E7E3] overflow-hidden bg-white">
                            <table className="w-full text-left text-xs">
                              <thead className="bg-[#EEF5F3] text-[#5C8374] font-semibold border-b border-[#D9E7E3]">
                                <tr>
                                  <th className="p-2.5">Technique</th>
                                  <th className="p-2.5">Name</th>
                                  <th className="p-2.5">IDF Rarity</th>
                                  <th className="p-2.5">Distinctiveness</th>
                                  <th className="p-2.5 text-right">Contribution</th>
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-[#E2ECE9]">
                                {match.driver_techniques?.map((d, dIdx) => (
                                  <tr key={dIdx} className="hover:bg-[#F2FAF6]">
                                    <td className="p-2.5 font-mono font-bold text-[#183D3D]">{d.technique_id}</td>
                                    <td className="p-2.5 font-medium text-[#040D12]">{d.name}</td>
                                    <td className="p-2.5 font-mono text-[#5C8374]">{d.rarity_weight}</td>
                                    <td className="p-2.5">
                                      <span
                                        className="inline-block px-2 py-0.5 rounded text-[10px] font-bold"
                                        style={{ backgroundColor: `${d.badge_color}15`, color: d.badge_color }}
                                      >
                                        {d.rarity_label}
                                      </span>
                                    </td>
                                    <td className="p-2.5 text-right font-bold text-[#059669]">
                                      {d.contribution_percentage}%
                                    </td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Side-by-Side Compare Modal */}
      <ReportCompareModal
        isOpen={Boolean(comparingMatch)}
        onClose={() => setComparingMatch(null)}
        targetReport={report}
        candidateMatch={comparingMatch}
      />
    </div>
  );
}
