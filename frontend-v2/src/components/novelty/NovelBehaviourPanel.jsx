import React, { useState } from 'react';
import {
  AlertCircle,
  Sparkles,
  Target,
  FileText,
  UserCheck,
  Binary,
  AlertTriangle,
  HelpCircle,
  CheckCircle2,
  Clock,
  Send,
  ExternalLink,
  ChevronDown,
  ChevronUp,
  Network,
  ShieldAlert,
  Info,
  Layers,
  Search
} from 'lucide-react';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '../ui/Card';
import { Badge } from '../ui/Badge';
import { Button } from '../ui/Button';
import { EmptyState } from '../ui/EmptyState';
import { useToast } from '../ui/Toast';

const STATUS_CONFIG = {
  UNDER_INVESTIGATION: {
    label: 'Under Investigation',
    badgeClass: 'bg-amber-100 text-amber-900 border-amber-300',
    icon: Clock
  },
  RELATED_TO_KNOWN_TECHNIQUE: {
    label: 'Related to Known Technique',
    badgeClass: 'bg-blue-100 text-blue-900 border-blue-300',
    icon: Target
  },
  POTENTIALLY_NEW_TECHNIQUE: {
    label: 'Potentially New Technique',
    badgeClass: 'bg-purple-100 text-purple-900 border-purple-300',
    icon: Sparkles
  },
  INSUFFICIENT_EVIDENCE: {
    label: 'Insufficient Evidence',
    badgeClass: 'bg-slate-100 text-slate-800 border-slate-300',
    icon: HelpCircle
  },
  VALIDATED_AS_KNOWN_BEHAVIOUR: {
    label: 'Validated as Known Behaviour',
    badgeClass: 'bg-emerald-100 text-emerald-900 border-emerald-300',
    icon: CheckCircle2
  }
};

export function NovelBehaviourPanel({
  findings = [],
  reportTitle = 'Report',
  jobId = null,
  onExploreGraph = null,
  onStatusUpdated = null
}) {
  const toast = useToast();
  const [activeTabByFinding, setActiveTabByFinding] = useState({});
  const [notesByFinding, setNotesByFinding] = useState({});
  const [statusByFinding, setStatusByFinding] = useState({});
  const [updatingFindingId, setUpdatingFindingId] = useState(null);
  const [searchQuery, setSearchQuery] = useState('');

  const getActiveTab = (fid) => activeTabByFinding[fid] || 'techniques';
  const setActiveTab = (fid, tab) => {
    setActiveTabByFinding(prev => ({ ...prev, [fid]: tab }));
  };

  const getNotes = (finding) => {
    if (notesByFinding[finding.finding_id] !== undefined) {
      return notesByFinding[finding.finding_id];
    }
    return finding.analyst_notes || '';
  };

  const getStatus = (finding) => {
    return statusByFinding[finding.finding_id] || finding.analyst_status || 'UNDER_INVESTIGATION';
  };

  const handleStatusChange = async (finding) => {
    const fid = finding.finding_id;
    const newStatus = getStatus(finding);
    const notes = getNotes(finding);

    setUpdatingFindingId(fid);
    try {
      const resp = await fetch(`/api/novelty/${fid}/investigation`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          analyst_status: newStatus,
          analyst_notes: notes,
          job_id: jobId
        })
      });

      if (!resp.ok) {
        throw new Error(`Server returned HTTP ${resp.status}`);
      }

      toast.success(
        'Investigation Status Updated',
        `Finding ${fid} set to "${STATUS_CONFIG[newStatus]?.label || newStatus}".`
      );

      if (onStatusUpdated) {
        onStatusUpdated(fid, newStatus, notes);
      }
    } catch (err) {
      toast.error('Update Failed', err.message || 'Could not save investigation status.');
    } finally {
      setUpdatingFindingId(null);
    }
  };

  const filteredFindings = findings.filter(f => {
    if (!searchQuery) return true;
    const q = searchQuery.toLowerCase();
    return (
      (f.observed_behaviour && f.observed_behaviour.toLowerCase().includes(q)) ||
      (f.finding_id && f.finding_id.toLowerCase().includes(q)) ||
      (f.best_mitre_match?.technique_name && f.best_mitre_match.technique_name.toLowerCase().includes(q))
    );
  });

  if (!findings || findings.length === 0) {
    return (
      <EmptyState
        title="No Unmapped Novel Behaviours Detected"
        description="All extracted tradecraft in this report matched canonical MITRE ATT&CK techniques with high calibrated confidence (≥ 76%). No unmapped attacker actions met the threshold for novel behavior investigation."
        variant="purple"
        actionLabel="Re-scan Text"
        onAction={() => window.location.reload()}
      />
    );
  }

  return (
    <div className="space-y-6 animate-fadeIn">
      {/* Scientific Epistemic Guardrail Notice */}
      <div className="bg-gradient-to-r from-purple-50 via-indigo-50 to-white border border-purple-200 rounded-2xl p-5 shadow-sm">
        <div className="flex items-start gap-3.5">
          <div className="w-10 h-10 rounded-xl bg-purple-600 text-white flex items-center justify-center flex-shrink-0 shadow-md">
            <Sparkles className="w-5 h-5" />
          </div>
          <div className="flex-1">
            <div className="flex items-center gap-2 flex-wrap mb-1">
              <h3 className="text-base font-bold text-purple-950">
                AI-Assisted Novel Tradecraft Detection & Investigation
              </h3>
              <Badge variant="outline" className="bg-purple-100/80 text-purple-900 border-purple-300 font-semibold text-[11px]">
                Human-in-the-Loop Triage
              </Badge>
              <Badge variant="secondary" className="text-[11px] font-mono bg-white border border-purple-200">
                {findings.length} Candidate Finding{findings.length === 1 ? '' : 's'}
              </Badge>
            </div>
            <p className="text-xs text-purple-900/80 leading-relaxed">
              ThreatTrace AI identifies attacker actions that lack high-confidence matches to the canonical MITRE ATT&CK ontology. 
              The system calculates an explainable <strong>Novelty Score</strong> and retrieves the <strong>closest known intelligence</strong> (techniques, historical reports, threat actors, malware, and CVEs) to assist cyber analysts during investigation. 
              <span className="block mt-1 font-semibold text-purple-950">
                * Note: Findings indicate unmapped or suspicious tradecraft under investigation, and are never automatically classified as confirmed zero-days.
              </span>
            </p>
          </div>
        </div>
      </div>

      {/* Filter / Search Bar */}
      <div className="flex items-center justify-between gap-4 flex-wrap">
        <div className="relative flex-1 min-w-[260px] max-w-md">
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            placeholder="Search observed behaviours, technique names, or finding IDs..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full pl-9 pr-4 py-2 text-xs rounded-xl bg-white border border-[#D9E7E3] focus:outline-none focus:ring-2 focus:ring-purple-500/30 text-[#040D12]"
          />
        </div>
        <p className="text-xs text-slate-500">
          Showing <span className="font-semibold text-slate-800">{filteredFindings.length}</span> of {findings.length} findings
        </p>
      </div>

      {/* Findings Cards List */}
      <div className="space-y-6">
        {filteredFindings.map((finding) => {
          const fid = finding.finding_id;
          const noveltyPct = Math.round((finding.novelty_score || 0) * 100);
          const evConfPct = Math.round((finding.evidence_confidence || 0) * 100);
          const bestMatch = finding.best_mitre_match || {};
          const currentStatus = getStatus(finding);
          const statusMeta = STATUS_CONFIG[currentStatus] || STATUS_CONFIG.UNDER_INVESTIGATION;
          const StatusIcon = statusMeta.icon;
          const activeTab = getActiveTab(fid);

          // Group similar items
          const similarList = finding.similar_intelligence || [];
          const similarTechs = similarList.filter(s => s.type === 'technique');
          const similarReports = similarList.filter(s => s.type === 'report');
          const similarActors = similarList.filter(s => s.type === 'actor');
          const similarMalware = similarList.filter(s => s.type === 'malware' || s.type === 'tool');
          const similarVulns = similarList.filter(s => s.type === 'vulnerability');

          return (
            <Card key={fid} className="bg-white border-purple-200/80 shadow-md hover:shadow-lg transition-all rounded-2xl overflow-hidden">
              {/* Card Header Bar */}
              <div className="bg-gradient-to-r from-purple-50/70 via-indigo-50/30 to-white px-6 py-4 border-b border-purple-100 flex flex-col md:flex-row md:items-center justify-between gap-3">
                <div className="flex items-center gap-2.5 flex-wrap">
                  <Badge variant="outline" className="bg-purple-600 text-white border-purple-600 font-mono text-xs px-2.5 py-0.5 shadow-sm">
                    {fid}
                  </Badge>
                  <Badge variant="outline" className="bg-purple-100 text-purple-900 border-purple-300 font-semibold text-xs">
                    POTENTIALLY NOVEL BEHAVIOUR
                  </Badge>
                  <span className={`inline-flex items-center gap-1 text-xs font-semibold px-2.5 py-0.5 rounded-full border ${statusMeta.badgeClass}`}>
                    <StatusIcon className="w-3.5 h-3.5" />
                    {statusMeta.label}
                  </span>
                </div>

                <div className="flex items-center gap-4">
                  {/* Novelty Score Gauge */}
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-medium text-slate-500">Novelty Score:</span>
                    <div className="flex items-center gap-1.5">
                      <div className="w-24 bg-slate-100 rounded-full h-2.5 overflow-hidden border border-slate-200">
                        <div
                          className="bg-gradient-to-r from-indigo-500 to-purple-600 h-2.5 rounded-full"
                          style={{ width: `${noveltyPct}%` }}
                        />
                      </div>
                      <span className="text-xs font-bold text-purple-950 font-mono">{noveltyPct}%</span>
                    </div>
                  </div>

                  {/* Evidence Confidence */}
                  <div className="text-xs text-slate-500 hidden sm:block">
                    Evidence Conf: <span className="font-bold text-slate-800 font-mono">{evConfPct}%</span>
                  </div>
                </div>
              </div>

              <CardContent className="p-6 space-y-6">
                {/* 1. Observed Behaviour Quote */}
                <div className="bg-slate-50 border-l-4 border-purple-600 rounded-r-xl p-4">
                  <div className="flex items-center justify-between gap-2 mb-1.5">
                    <span className="text-[11px] font-bold uppercase tracking-wider text-purple-950 flex items-center gap-1.5">
                      <ShieldAlert className="w-4 h-4 text-purple-600" />
                      Observed Attacker Behaviour (Preserved CTI Evidence)
                    </span>
                    <span className="text-[11px] text-slate-500">
                      Source: <strong className="text-slate-700">{finding.source_report || reportTitle}</strong>
                    </span>
                  </div>
                  <p className="text-sm font-medium text-slate-900 italic leading-relaxed">
                    "{finding.observed_behaviour}"
                  </p>
                </div>

                {/* 2. MITRE Match Comparison Banner */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="bg-amber-50/60 border border-amber-200/80 rounded-xl p-3.5 flex items-center justify-between">
                    <div>
                      <span className="text-[11px] font-bold text-amber-900 uppercase block mb-0.5">
                        Closest MITRE ATT&CK Match
                      </span>
                      <p className="text-sm font-bold text-slate-900">
                        {bestMatch.technique_id ? `${bestMatch.technique_id}: ${bestMatch.technique_name}` : 'No Close Match'}
                      </p>
                      <p className="text-xs text-amber-800/80 mt-0.5">
                        Tactic: {bestMatch.tactic || 'Unknown'} • Semantic Similarity: {bestMatch.similarity ? `${Math.round(bestMatch.similarity * 100)}%` : 'N/A'}
                      </p>
                    </div>
                    <Badge variant="outline" className="bg-amber-100 text-amber-900 border-amber-300 text-[10px] font-bold">
                      Below Threshold (&lt; 76%)
                    </Badge>
                  </div>

                  <div className="bg-purple-50/60 border border-purple-200/80 rounded-xl p-3.5 flex items-center justify-between">
                    <div>
                      <span className="text-[11px] font-bold text-purple-900 uppercase block mb-0.5">
                        Novelty Score Derivation
                      </span>
                      <p className="text-xs text-purple-950 leading-snug">
                        Semantic Distance: <strong>{Math.round((1.0 - (bestMatch.similarity || 0)) * 100)}%</strong> from closest ATT&CK profile with high-intensity attacker action markers.
                      </p>
                    </div>
                    {onExploreGraph && (
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => onExploreGraph(fid)}
                        className="border-purple-300 text-purple-800 hover:bg-purple-100 flex-shrink-0 text-xs"
                      >
                        <Network className="w-3.5 h-3.5 mr-1 text-purple-600" />
                        Graph View
                      </Button>
                    )}
                  </div>
                </div>

                {/* 3. Closest Known Intelligence Multi-Entity Tabs */}
                <div className="space-y-3 pt-2">
                  <div className="flex items-center justify-between border-b border-slate-200 pb-2">
                    <h4 className="text-xs font-bold uppercase tracking-wider text-slate-700 flex items-center gap-1.5">
                      <Layers className="w-4 h-4 text-indigo-600" />
                      Closest Known Intelligence (Multi-Entity Similarity Search)
                    </h4>
                  </div>

                  {/* Tab Navigation */}
                  <div className="flex items-center gap-2 flex-wrap border-b border-slate-100 pb-2">
                    <button
                      onClick={() => setActiveTab(fid, 'techniques')}
                      className={`text-xs font-semibold px-3 py-1.5 rounded-lg transition-all flex items-center gap-1.5 ${
                        activeTab === 'techniques'
                          ? 'bg-purple-600 text-white shadow-sm'
                          : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                      }`}
                    >
                      <Target className="w-3.5 h-3.5" />
                      Techniques ({similarTechs.length})
                    </button>
                    <button
                      onClick={() => setActiveTab(fid, 'reports')}
                      className={`text-xs font-semibold px-3 py-1.5 rounded-lg transition-all flex items-center gap-1.5 ${
                        activeTab === 'reports'
                          ? 'bg-purple-600 text-white shadow-sm'
                          : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                      }`}
                    >
                      <FileText className="w-3.5 h-3.5" />
                      Historical Reports ({similarReports.length})
                    </button>
                    <button
                      onClick={() => setActiveTab(fid, 'actors')}
                      className={`text-xs font-semibold px-3 py-1.5 rounded-lg transition-all flex items-center gap-1.5 ${
                        activeTab === 'actors'
                          ? 'bg-purple-600 text-white shadow-sm'
                          : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                      }`}
                    >
                      <UserCheck className="w-3.5 h-3.5" />
                      Threat Actors ({similarActors.length})
                    </button>
                    <button
                      onClick={() => setActiveTab(fid, 'malware')}
                      className={`text-xs font-semibold px-3 py-1.5 rounded-lg transition-all flex items-center gap-1.5 ${
                        activeTab === 'malware'
                          ? 'bg-purple-600 text-white shadow-sm'
                          : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                      }`}
                    >
                      <Binary className="w-3.5 h-3.5" />
                      Malware & Tools ({similarMalware.length})
                    </button>
                    {similarVulns.length > 0 && (
                      <button
                        onClick={() => setActiveTab(fid, 'vulns')}
                        className={`text-xs font-semibold px-3 py-1.5 rounded-lg transition-all flex items-center gap-1.5 ${
                          activeTab === 'vulns'
                            ? 'bg-purple-600 text-white shadow-sm'
                            : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                        }`}
                      >
                        <AlertTriangle className="w-3.5 h-3.5 text-red-500" />
                        CVEs ({similarVulns.length})
                      </button>
                    )}
                  </div>

                  {/* Tab Content Panels */}
                  <div className="pt-2">
                    {/* A. TECHNIQUES TAB */}
                    {activeTab === 'techniques' && (
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                        {similarTechs.length === 0 ? (
                          <p className="text-xs text-slate-500 py-4 col-span-2">No similar technique candidates found.</p>
                        ) : (
                          similarTechs.map((tech, idx) => (
                            <div key={idx} className="border border-slate-200 rounded-xl p-3 bg-white hover:border-purple-300 transition-all">
                              <div className="flex items-center justify-between gap-2 mb-1">
                                <div className="flex items-center gap-1.5">
                                  <Badge variant="outline" className="font-mono text-[11px] bg-slate-50 text-slate-800">
                                    {tech.id}
                                  </Badge>
                                  <span className="text-xs font-bold text-slate-900 truncate max-w-[180px]">
                                    {tech.name}
                                  </span>
                                </div>
                                <Badge variant="secondary" className="bg-purple-50 text-purple-900 border-purple-200 font-bold text-[11px]">
                                  {Math.round((tech.similarity || 0) * 100)}% Sim
                                </Badge>
                              </div>
                              <p className="text-xs text-slate-600 mb-2 leading-relaxed">
                                {tech.reason}
                              </p>
                              {tech.evidence && (
                                <p className="text-[11px] text-slate-500 italic bg-slate-50 p-2 rounded-lg border border-slate-100">
                                  "{tech.evidence}"
                                </p>
                              )}
                            </div>
                          ))
                        )}
                      </div>
                    )}

                    {/* B. HISTORICAL REPORTS TAB */}
                    {activeTab === 'reports' && (
                      <div className="space-y-2.5">
                        {similarReports.length === 0 ? (
                          <p className="text-xs text-slate-500 py-4">No historical report correlations discovered for this behaviour.</p>
                        ) : (
                          similarReports.map((rep, idx) => (
                            <div key={idx} className="border border-slate-200 rounded-xl p-3.5 bg-white hover:border-purple-300 transition-all">
                              <div className="flex items-start justify-between gap-2 mb-1.5">
                                <div>
                                  <div className="flex items-center gap-2 flex-wrap">
                                    <Badge variant="outline" className="bg-slate-100 text-slate-800 text-[10px] font-semibold">
                                      {rep.source || 'CTI Source'}
                                    </Badge>
                                    <span className="text-xs font-bold text-slate-900">
                                      {rep.name}
                                    </span>
                                  </div>
                                </div>
                                <Badge variant="secondary" className="bg-indigo-50 text-indigo-900 border-indigo-200 font-bold text-[11px]">
                                  {Math.round((rep.similarity || 0) * 100)}% Match
                                </Badge>
                              </div>
                              <p className="text-xs text-slate-600 mb-2">
                                {rep.reason}
                              </p>
                              {rep.evidence && (
                                <p className="text-[11px] text-slate-600 bg-slate-50 p-2 rounded-lg border border-slate-100">
                                  <strong>Published Excerpt:</strong> "{rep.evidence}"
                                </p>
                              )}
                            </div>
                          ))
                        )}
                      </div>
                    )}

                    {/* C. THREAT ACTORS TAB */}
                    {activeTab === 'actors' && (
                      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                        {similarActors.length === 0 ? (
                          <p className="text-xs text-slate-500 py-4 col-span-3">No threat actor tradecraft nexus identified.</p>
                        ) : (
                          similarActors.map((actor, idx) => (
                            <div key={idx} className="border border-slate-200 rounded-xl p-3 bg-white hover:border-purple-300 transition-all">
                              <div className="flex items-center justify-between gap-1 mb-1.5">
                                <span className="text-xs font-bold text-slate-900 truncate">
                                  {actor.name}
                                </span>
                                <Badge variant="secondary" className="bg-purple-50 text-purple-900 border-purple-200 text-[10px] font-bold">
                                  {Math.round((actor.similarity || 0) * 100)}%
                                </Badge>
                              </div>
                              <p className="text-xs text-slate-600 mb-1.5">
                                {actor.reason}
                              </p>
                              {actor.details?.aliases?.length > 0 && (
                                <p className="text-[10px] text-slate-500 truncate">
                                  Aliases: {actor.details.aliases.join(', ')}
                                </p>
                              )}
                            </div>
                          ))
                        )}
                      </div>
                    )}

                    {/* D. MALWARE & TOOLS TAB */}
                    {activeTab === 'malware' && (
                      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                        {similarMalware.length === 0 ? (
                          <p className="text-xs text-slate-500 py-4 col-span-3">No malware tool characteristics matched.</p>
                        ) : (
                          similarMalware.map((tool, idx) => (
                            <div key={idx} className="border border-slate-200 rounded-xl p-3 bg-white hover:border-purple-300 transition-all">
                              <div className="flex items-center justify-between gap-1 mb-1.5">
                                <div className="flex items-center gap-1.5">
                                  <Badge variant="outline" className="text-[10px] bg-slate-50 text-slate-700 uppercase">
                                    {tool.details?.software_type || 'Tool'}
                                  </Badge>
                                  <span className="text-xs font-bold text-slate-900 truncate">
                                    {tool.name}
                                  </span>
                                </div>
                                <Badge variant="secondary" className="bg-purple-50 text-purple-900 border-purple-200 text-[10px] font-bold">
                                  {Math.round((tool.similarity || 0) * 100)}%
                                </Badge>
                              </div>
                              <p className="text-xs text-slate-600">
                                {tool.reason}
                              </p>
                            </div>
                          ))
                        )}
                      </div>
                    )}

                    {/* E. VULNERABILITIES / CVES TAB */}
                    {activeTab === 'vulns' && (
                      <div className="space-y-2">
                        {similarVulns.map((v, idx) => (
                          <div key={idx} className="border border-red-200 bg-red-50/40 rounded-xl p-3 flex items-center justify-between">
                            <div>
                              <div className="flex items-center gap-2 mb-1">
                                <span className="font-mono font-bold text-xs text-red-900">{v.name}</span>
                                <Badge variant="outline" className="bg-red-100 text-red-900 border-red-300 text-[10px] font-bold">
                                  CISA KEV Listed
                                </Badge>
                              </div>
                              <p className="text-xs text-slate-700">{v.reason}</p>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>

                {/* 4. Analyst Investigation Triage Bar */}
                <div className="bg-slate-50 border border-slate-200 rounded-xl p-4 space-y-3">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <span className="text-xs font-bold uppercase tracking-wider text-slate-800 flex items-center gap-1.5">
                      <UserCheck className="w-4 h-4 text-purple-600" />
                      Analyst Triage & Investigation Status
                    </span>
                    <span className="text-[11px] text-slate-500">
                      Last Updated: {new Date(finding.updated_at || Date.now()).toLocaleTimeString()}
                    </span>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2">
                    {Object.entries(STATUS_CONFIG).map(([key, config]) => {
                      const isSelected = currentStatus === key;
                      const Icon = config.icon;
                      return (
                        <button
                          key={key}
                          type="button"
                          onClick={() => setStatusByFinding(prev => ({ ...prev, [fid]: key }))}
                          className={`p-2 rounded-xl text-left border text-xs font-semibold transition-all flex items-center gap-2 ${
                            isSelected
                              ? `${config.badgeClass} ring-2 ring-purple-600/30 shadow-sm font-bold`
                              : 'bg-white border-slate-200 text-slate-700 hover:bg-slate-100'
                          }`}
                        >
                          <Icon className="w-3.5 h-3.5 flex-shrink-0" />
                          <span className="truncate">{config.label}</span>
                        </button>
                      );
                    })}
                  </div>

                  {/* Notes input and Save Button */}
                  <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5 pt-1">
                    <input
                      type="text"
                      placeholder="Add analyst investigation notes / evidence context..."
                      value={getNotes(finding)}
                      onChange={(e) => setNotesByFinding(prev => ({ ...prev, [fid]: e.target.value }))}
                      className="flex-1 px-3 py-2 text-xs rounded-xl bg-white border border-slate-200 focus:outline-none focus:ring-2 focus:ring-purple-500/30 text-slate-900"
                    />
                    <Button
                      size="sm"
                      onClick={() => handleStatusChange(finding)}
                      disabled={updatingFindingId === fid}
                      className="bg-purple-600 hover:bg-purple-700 text-white font-semibold px-4 text-xs shadow-sm"
                    >
                      {updatingFindingId === fid ? (
                        'Saving...'
                      ) : (
                        <>
                          <Send className="w-3.5 h-3.5 mr-1.5" />
                          Save Triage
                        </>
                      )}
                    </Button>
                  </div>
                </div>
              </CardContent>
            </Card>
          );
        })}
      </div>
    </div>
  );
}
