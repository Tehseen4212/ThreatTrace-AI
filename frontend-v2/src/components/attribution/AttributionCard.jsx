import React, { useState } from 'react';
import {
  UserCheck,
  Shield,
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  ExternalLink,
  Target,
  Sparkles,
  Info,
  HelpCircle,
  BarChart3,
  Fingerprint
} from 'lucide-react';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '../ui/Card';
import { Badge } from '../ui/Badge';
import { EpistemicBadge } from '../ui/EpistemicBadge';
import { EpistemicAlert } from '../ui/EpistemicAlert';

export function AttributionCard({ attributionData, reportData }) {
  const [expandedActorId, setExpandedActorId] = useState(null);

  const attribution = attributionData || reportData?.report?.attribution || reportData?.attribution;

  if (!attribution) {
    return (
      <Card className="bg-white border-[#D9E7E3]">
        <CardContent className="p-8 text-center text-sm text-[#5C8374]">
          <Fingerprint className="w-8 h-8 mx-auto text-[#93B1A6] mb-2 animate-pulse" />
          <p className="font-semibold text-[#040D12]">No Attribution Analysis Available</p>
          <p className="text-xs text-[#5C8374] mt-1">
            Run report analysis to generate rarity-weighted threat actor fingerprinting.
          </p>
        </CardContent>
      </Card>
    );
  }

  const {
    verdict,
    confidence_score = 0,
    confidence_level = 'Insufficient Evidence',
    summary,
    top_matches = [],
    distinctive_techniques = []
  } = attribution;

  const isInsufficient = verdict === 'INSUFFICIENT_EVIDENCE' || top_matches.length === 0;

  // Toggle accordion for driver techniques
  const toggleActor = (actorId) => {
    setExpandedActorId((prev) => (prev === actorId ? null : actorId));
  };

  // Rank badge styling
  const getRankBadge = (index) => {
    if (index === 0) return 'bg-[#d97706]/15 text-[#b45309] border-[#fde68a]';
    if (index === 1) return 'bg-[#475569]/15 text-[#334155] border-[#cbd5e1]';
    return 'bg-[#78350f]/10 text-[#78350f] border-[#fed7aa]';
  };

  return (
    <Card className="bg-white border-[#D9E7E3] overflow-hidden shadow-sm">
      <CardHeader className="border-b border-[#D9E7E3] bg-[#EEF5F3]/50 pb-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 mb-1">
              <EpistemicBadge
                tier={isInsufficient ? 'INSUFFICIENT_EVIDENCE' : 'RECONSTRUCTED'}
                size="sm"
              />
              <Badge variant="outline" className="text-[10px] font-mono border-[#D9E7E3] text-[#183D3D]">
                {confidence_level}
              </Badge>
              <span className="text-xs text-[#5C8374] font-medium">• Rarity-Weighted TF-IDF (176 MITRE Actors)</span>
            </div>
            <CardTitle className="flex items-center gap-2 text-lg">
              <Fingerprint className="w-5 h-5 text-[#183D3D]" />
              Threat Actor Fingerprint & Probabilistic Attribution
            </CardTitle>
            <CardDescription className="text-xs text-[#5C8374] mt-0.5">
              Reconstructed actor fingerprinting comparing extracted TTP rarity against 176 MITRE threat group profiles
            </CardDescription>
          </div>

          {/* Overall Similarity Radial Badge */}
          {!isInsufficient && (
            <div className="flex items-center gap-3 bg-white p-2.5 rounded-xl border border-[#D9E7E3] shadow-sm">
              <div className="text-right">
                <span className="text-[10px] uppercase font-bold text-[#5C8374] block">Top Match</span>
                <span className="text-base font-bold text-[#040D12]">{top_matches[0]?.actor_name}</span>
              </div>
              <div className="w-12 h-12 rounded-xl bg-gradient-to-br from-[#183D3D] to-[#040D12] text-white flex flex-col items-center justify-center font-bold font-mono text-xs">
                <span>{Math.round(confidence_score * 100)}%</span>
                <span className="text-[8px] text-[#4FBE8D] font-normal uppercase">Sim</span>
              </div>
            </div>
          )}
        </div>
      </CardHeader>

      <CardContent className="p-5 space-y-6">
        {/* Epistemic Alert Statement */}
        {isInsufficient ? (
          <EpistemicAlert
            tier="INSUFFICIENT_EVIDENCE"
            title="Insufficient Evidence for Confident Threat Actor Attribution"
            description={summary || "Report lacks sufficient distinctive/rare technique overlap to establish a reliable threat actor fingerprint above the 0.18 threshold."}
          />
        ) : (
          <EpistemicAlert
            tier="RECONSTRUCTED"
            title={`Probabilistic Attribution: ${top_matches[0]?.actor_name} (${Math.round(confidence_score * 100)}% consistency)`}
            description={`${summary} Attribution is an epistemic reconstruction derived from rarity-weighted technique co-occurrences; direct confirmation requires adversary forensic corroboration.`}
          />
        )}

        {/* 21st.dev Leaderboard: Ranked Actor Matches */}
        {!isInsufficient ? (
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <h4 className="text-xs font-bold uppercase tracking-wider text-[#5C8374]">
                Ranked Candidate Profiles (Top 3)
              </h4>
              <span className="text-[11px] text-[#5C8374]">Click actor to view driver techniques</span>
            </div>

            <div className="space-y-3">
              {top_matches.map((match, idx) => {
                const isExpanded = expandedActorId === match.actor_id || (idx === 0 && expandedActorId === null);
                const scorePct = match.similarity_percentage;

                return (
                  <div
                    key={match.actor_id}
                    className={`rounded-xl border transition-all duration-300 overflow-hidden ${
                      idx === 0
                        ? 'bg-white border-[#183D3D]/30 shadow-md'
                        : 'bg-[#EEF5F3]/50 border-[#D9E7E3] hover:bg-white hover:border-[#93B1A6]'
                    }`}
                  >
                    {/* Header Row */}
                    <div
                      onClick={() => toggleActor(match.actor_id)}
                      className="p-4 cursor-pointer flex flex-col sm:flex-row sm:items-center justify-between gap-3 select-none"
                    >
                      <div className="flex items-center gap-3">
                        {/* Rank Badge */}
                        <div
                          className={`w-7 h-7 rounded-lg border font-bold text-xs flex items-center justify-center flex-shrink-0 ${getRankBadge(
                            idx
                          )}`}
                        >
                          #{idx + 1}
                        </div>

                        <div>
                          <div className="flex items-center gap-2 flex-wrap">
                            <h4 className="text-sm font-bold text-[#040D12]">{match.actor_name}</h4>
                            <span className="text-xs font-mono font-semibold text-[#5C8374] bg-white px-2 py-0.5 rounded border border-[#D9E7E3]">
                              {match.actor_id}
                            </span>
                            {idx === 0 && (
                              <Badge variant="critical" className="text-[10px] py-0">
                                Primary Candidate
                              </Badge>
                            )}
                          </div>
                          {match.aliases && match.aliases.length > 0 && (
                            <p className="text-[11px] text-[#5C8374] mt-0.5">
                              aka: {match.aliases.slice(0, 3).join(', ')}
                            </p>
                          )}
                        </div>
                      </div>

                      {/* Tremor-Style Progress Bar & Score Metric */}
                      <div className="flex items-center gap-4 sm:w-64">
                        <div className="flex-1 space-y-1">
                          <div className="flex justify-between text-[11px] font-mono">
                            <span className="text-[#5C8374]">Behavioral Overlap</span>
                            <span className="font-bold text-[#183D3D]">{scorePct}%</span>
                          </div>
                          {/* Progress Track */}
                          <div className="w-full bg-[#D9E7E3] h-2 rounded-full overflow-hidden">
                            <div
                              className={`h-full rounded-full transition-all duration-700 ${
                                idx === 0
                                  ? 'bg-gradient-to-r from-[#d97706] to-[#dc2626]'
                                  : 'bg-[#183D3D]'
                              }`}
                              style={{ width: `${scorePct}%` }}
                            />
                          </div>
                        </div>

                        <div className="flex-shrink-0 text-[#5C8374]">
                          {isExpanded ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                        </div>
                      </div>
                    </div>

                    {/* Expandable Driver Breakdown Section */}
                    {isExpanded && (
                      <div className="p-4 bg-[#EEF5F3]/80 border-t border-[#D9E7E3] space-y-3 animate-fadeIn">
                        <div className="flex items-center justify-between text-xs text-[#5C8374]">
                          <span className="font-semibold text-[#040D12]">
                            Attribution Drivers ({match.driver_techniques.length} Overlapping Techniques)
                          </span>
                          <span>Sorted by Mathematical Score Contribution</span>
                        </div>

                        <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                          {match.driver_techniques.map((tech) => (
                            <div
                              key={tech.technique_id}
                              className="p-3 rounded-lg bg-white border border-[#D9E7E3] space-y-2 shadow-xs"
                            >
                              <div className="flex items-center justify-between gap-1">
                                <div className="flex items-center gap-1.5 min-w-0">
                                  <code className="text-[11px] font-bold text-[#183D3D] bg-[#EEF5F3] px-1.5 py-0.5 rounded border border-[#D9E7E3]">
                                    {tech.technique_id}
                                  </code>
                                  <span className="text-xs font-semibold text-[#040D12] truncate">
                                    {tech.name}
                                  </span>
                                </div>
                                <span
                                  className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase whitespace-nowrap ${
                                    tech.rarity_tier === 'signature'
                                      ? 'bg-red-100 text-red-700 border border-red-200'
                                      : tech.rarity_tier === 'specialized'
                                      ? 'bg-amber-100 text-amber-700 border border-amber-200'
                                      : 'bg-gray-100 text-gray-700 border border-gray-200'
                                  }`}
                                >
                                  {tech.rarity_label}
                                </span>
                              </div>

                              {/* Contribution Meter */}
                              <div className="flex items-center justify-between text-[11px] font-mono text-[#5C8374] pt-1 border-t border-[#EEF5F3]">
                                <span>Score Driver:</span>
                                <span className="font-bold text-[#183D3D]">
                                  +{tech.contribution_percentage}% contribution
                                </span>
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        ) : (
          /* Insufficient Evidence Fallback */
          <div className="p-6 rounded-xl border border-dashed border-[#D9E7E3] text-center space-y-3 bg-[#EEF5F3]/40">
            <AlertTriangle className="w-8 h-8 text-[#E0A64D] mx-auto" />
            <div className="max-w-md mx-auto space-y-1">
              <h4 className="text-sm font-bold text-[#040D12]">Insufficient Behavioral Distinctiveness</h4>
              <p className="text-xs text-[#5C8374]">
                The mapped techniques in this report (e.g. commodity tools) are widely shared across dozens of threat groups and do not reach the threshold for reliable attribution.
              </p>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
