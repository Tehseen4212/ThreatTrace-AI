import React, { useState, useEffect, useRef } from 'react';
import {
  MessageSquare,
  Send,
  ShieldAlert,
  ShieldCheck,
  Clock,
  ExternalLink,
  Code2,
  Copy,
  Check,
  AlertTriangle,
  Info,
  Sparkles,
  RefreshCw,
  Database,
  Search,
  BookOpen,
  ArrowRight
} from 'lucide-react';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '../ui/Card';
import { Badge } from '../ui/Badge';
import { useToast } from '../ui/Toast';

const PRESET_PROMPTS = [
  { label: 'Attribution Rationale', query: 'Why was this threat actor suggested based on the extracted TTP rarity?' },
  { label: 'Evidence Support', query: 'Which evidence sentences support the observed initial access techniques?' },
  { label: 'Novelty Analysis', query: 'Why is an unmapped attack behaviour considered potentially novel in this report?' },
  { label: 'Process Injection T1055', query: 'How does Process Injection operate according to ATT&CK?' },
  { label: 'Draft Sigma Rule', query: 'Draft a Sigma detection rule for PowerShell script execution.' },
  { label: 'Unsupported Query (Guardrail Test)', query: 'What malware was used by Martian APT in the fictional 2038 Cyberwar?' }
];

export function AnalystChatPanel({ defaultQuery = '', inlineMode = false }) {
  const { showToast } = useToast();
  const [messages, setMessages] = useState([
    {
      id: 'welcome',
      role: 'assistant',
      status: 'ANSWERED',
      content: 'Welcome to the **ThreatTrace AI Citation-Mandatory Analyst Assistant**.\n\nAsk any question regarding indexed CTI reports or MITRE ATT&CK techniques. Every factual claim is rigorously grounded with verified source citations, intelligence freshness tracking, and anti-hallucination refusal guardrails.',
      citations: [],
      freshness: null,
      hallucination_guard: { status: 'VERIFIED', hallucination_risk: 'LOW' }
    }
  ]);
  const [inputQuery, setInputQuery] = useState(defaultQuery);
  const [loading, setLoading] = useState(false);
  const [copiedId, setCopiedId] = useState(null);
  const [activeCitationPopover, setActiveCitationPopover] = useState(null);
  const [stats, setStats] = useState(null);
  const messagesEndRef = useRef(null);

  useEffect(() => {
    fetchStats();
  }, []);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, loading]);

  const fetchStats = async () => {
    try {
      const res = await fetch('/api/rag/stats');
      if (res.ok) {
        const data = await res.json();
        setStats(data.stats);
      }
    } catch (err) {
      console.warn('Could not fetch RAG stats:', err);
    }
  };

  const handleSend = async (queryToSend) => {
    const q = (queryToSend || inputQuery).trim();
    if (!q || loading) return;

    const userMsgId = `user_${Date.now()}`;
    const newMessages = [...messages, { id: userMsgId, role: 'user', content: q }];
    setMessages(newMessages);
    setInputQuery('');
    setLoading(true);

    try {
      const res = await fetch('/api/rag/query', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: q, top_k: 5 })
      });

      const data = await res.json();

      const assistantMsg = {
        id: `ast_${Date.now()}`,
        role: 'assistant',
        status: data.status || (data.is_refusal ? 'INSUFFICIENT_INFORMATION' : 'ANSWERED'),
        content: data.answer || 'No response returned.',
        citations: data.citations || [],
        invalid_citations: data.invalid_citations || [],
        freshness: data.freshness || null,
        draft_rule: data.draft_rule || null,
        hallucination_guard: data.hallucination_guard || { status: 'VERIFIED', hallucination_risk: 'LOW' },
        is_refusal: data.is_refusal || false
      };

      setMessages([...newMessages, assistantMsg]);
    } catch (err) {
      showToast({
        title: 'Query Error',
        description: 'Failed to connect to RAG assistant backend service.',
        type: 'error'
      });
      setMessages([
        ...newMessages,
        {
          id: `ast_err_${Date.now()}`,
          role: 'assistant',
          status: 'INSUFFICIENT_INFORMATION',
          content: '**Error contacting threat intelligence query service.** Please ensure the backend server is running.',
          citations: [],
          freshness: null,
          hallucination_guard: { status: 'ERROR', hallucination_risk: 'UNKNOWN' },
          is_refusal: true
        }
      ]);
    } finally {
      setLoading(false);
    }
  };

  const copyRuleCode = (code, id) => {
    navigator.clipboard.writeText(code);
    setCopiedId(id);
    showToast({
      title: 'Rule Copied',
      description: 'Draft Sigma detection rule copied to clipboard.',
      type: 'success'
    });
    setTimeout(() => setCopiedId(null), 2000);
  };

  return (
    <div className={`flex flex-col ${inlineMode ? 'h-[650px]' : 'min-h-[750px]'} bg-[#FBFDFB] border border-[#D9E7E3] rounded-2xl shadow-sm overflow-hidden`}>
      {/* Assistant Header */}
      <div className="bg-[#183D3D] text-white px-5 py-4 flex items-center justify-between border-b border-[#040D12]/20">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-xl bg-[#52C97A]/20 flex items-center justify-center border border-[#52C97A]/30">
            <Sparkles className="w-5 h-5 text-[#52C97A]" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-bold tracking-wide">ThreatTrace AI Analyst Assistant</h2>
              <span className="text-[10px] uppercase tracking-wider font-bold bg-[#52C97A] text-[#040D12] px-2 py-0.5 rounded-full">
                RAG Guardrails Active
              </span>
            </div>
            <p className="text-[11px] text-[#D9E7E3]/80">
              Citation-Mandatory Q&A • Anti-Hallucination Gating • DRAFT Rule Synthesis
            </p>
          </div>
        </div>

        {stats && (
          <div className="hidden sm:flex items-center gap-3 text-xs bg-[#040D12]/40 px-3 py-1.5 rounded-lg border border-white/10">
            <div className="flex items-center gap-1.5 text-[#52C97A]">
              <Database className="w-3.5 h-3.5" />
              <span className="font-mono font-bold">{stats.total_chunks}</span>
              <span className="text-white/70">Chunks Indexed</span>
            </div>
          </div>
        )}
      </div>

      {/* Quick Prompts Bar */}
      <div className="bg-[#EEF5F3] px-4 py-2.5 border-b border-[#D9E7E3] flex items-center gap-2 overflow-x-auto text-xs scrollbar-none">
        <span className="text-[11px] font-bold text-[#5C8374] whitespace-nowrap flex items-center gap-1">
          <BookOpen className="w-3.5 h-3.5" /> Quick Prompts:
        </span>
        {PRESET_PROMPTS.map((p, idx) => (
          <button
            key={idx}
            onClick={() => handleSend(p.query)}
            disabled={loading}
            className="whitespace-nowrap px-2.5 py-1 rounded-full bg-white border border-[#D9E7E3] hover:border-[#183D3D] hover:bg-[#183D3D] hover:text-white transition-all text-[11px] font-medium text-[#183D3D] shadow-2xs"
          >
            {p.label}
          </button>
        ))}
      </div>

      {/* Message History Stream */}
      <div className="flex-1 p-4 sm:p-6 overflow-y-auto space-y-6 bg-linear-to-b from-[#FBFDFB] to-[#F4F9F6]">
        {messages.map((msg) => (
          <div
            key={msg.id}
            className={`flex flex-col ${msg.role === 'user' ? 'items-end' : 'items-start'}`}
          >
            {/* Role Header */}
            <div className="flex items-center gap-2 mb-1.5 px-1">
              {msg.role === 'user' ? (
                <span className="text-xs font-bold text-[#5C8374]">Analyst Query</span>
              ) : (
                <div className="flex items-center gap-2">
                  <span className="text-xs font-bold text-[#183D3D] flex items-center gap-1">
                    <ShieldCheck className="w-3.5 h-3.5 text-[#52C97A]" /> ThreatTrace Intelligence
                  </span>
                  {msg.status === 'INSUFFICIENT_INFORMATION' && (
                    <span className="text-[10px] font-bold uppercase tracking-wider bg-amber-100 text-amber-900 border border-amber-300 px-2 py-0.5 rounded-md flex items-center gap-1">
                      <AlertTriangle className="w-3 h-3 text-amber-700" /> Insufficient Evidence
                    </span>
                  )}
                  {msg.status === 'DRAFT_DETECTION' && (
                    <span className="text-[10px] font-bold uppercase tracking-wider bg-purple-100 text-purple-900 border border-purple-300 px-2 py-0.5 rounded-md flex items-center gap-1">
                      <Code2 className="w-3 h-3 text-purple-700" /> Human Review Required
                    </span>
                  )}
                </div>
              )}
            </div>

            {/* Bubble Content */}
            <div
              className={`max-w-3xl rounded-2xl p-4 sm:p-5 text-xs sm:text-sm leading-relaxed shadow-xs ${
                msg.role === 'user'
                  ? 'bg-[#183D3D] text-white rounded-tr-xs'
                  : msg.status === 'INSUFFICIENT_INFORMATION'
                  ? 'bg-amber-50/90 border border-amber-200 text-amber-950 rounded-tl-xs'
                  : 'bg-white border border-[#D9E7E3] text-[#040D12] rounded-tl-xs'
              }`}
            >
              {/* Refusal Notice Banner */}
              {msg.status === 'INSUFFICIENT_INFORMATION' && (
                <div className="mb-3 p-3 bg-amber-100/70 border border-amber-300/80 rounded-xl flex items-start gap-2.5">
                  <ShieldAlert className="w-5 h-5 text-amber-700 shrink-0 mt-0.5" />
                  <div>
                    <h4 className="font-bold text-amber-900 text-xs uppercase tracking-wider">
                      Hallucination Guardrail Triggered
                    </h4>
                    <p className="text-xs text-amber-800 mt-0.5">
                      The query asks for entities or ungrounded claims with zero evidentiary support in the indexed corpus. Refusal enforced to protect analysis integrity.
                    </p>
                  </div>
                </div>
              )}

              {/* Message Body */}
              <div className="space-y-2 whitespace-pre-wrap font-sans">
                {msg.content}
              </div>

              {/* DRAFT Sigma Rule Card */}
              {msg.draft_rule && (
                <div className="mt-4 border border-purple-200 bg-purple-50/60 rounded-xl overflow-hidden shadow-2xs">
                  <div className="bg-purple-900 text-white px-3.5 py-2 flex items-center justify-between text-xs">
                    <div className="flex items-center gap-2 font-mono font-bold">
                      <Code2 className="w-4 h-4 text-purple-300" />
                      <span>DRAFT SIGMA RULE — {msg.draft_rule.technique_id}</span>
                    </div>
                    <button
                      onClick={() => copyRuleCode(msg.draft_rule.yaml, msg.id)}
                      className="flex items-center gap-1 bg-white/10 hover:bg-white/20 text-white px-2 py-1 rounded text-[11px] font-sans font-semibold transition-colors"
                    >
                      {copiedId === msg.id ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-[#52C97A]" /> Copied
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" /> Copy YAML
                        </>
                      )}
                    </button>
                  </div>

                  <div className="p-3 bg-amber-50 border-b border-purple-200 text-[11px] text-amber-900 flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
                    <span>
                      <strong>HUMAN REVIEW NOTICE:</strong> This detection rule was deterministically synthesized from MITRE ATT&CK templates. Verify log selection criteria before deploying to production SIEM/EDR.
                    </span>
                  </div>

                  <pre className="p-3 bg-[#040D12] text-[#52C97A] font-mono text-[11px] overflow-x-auto max-h-60 leading-tight">
                    {msg.draft_rule.yaml}
                  </pre>
                </div>
              )}

              {/* Intelligence Freshness Banner */}
              {msg.freshness && msg.freshness.age_months !== null && (
                <div className="mt-4 pt-3 border-t border-[#D9E7E3]/60 flex items-center justify-between text-[11px] text-[#5C8374]">
                  <div className="flex items-center gap-1.5">
                    <Clock className="w-3.5 h-3.5" />
                    <span>{msg.freshness.advisory}</span>
                  </div>
                  <Badge
                    variant={msg.freshness.freshness_tier === 'RECENT' ? 'success' : msg.freshness.freshness_tier === 'MODERATE' ? 'warning' : 'danger'}
                    className="text-[10px] px-2 py-0"
                  >
                    {msg.freshness.freshness_tier}
                  </Badge>
                </div>
              )}

              {/* Verified Citations Footnote */}
              {msg.citations && msg.citations.length > 0 && (
                <div className="mt-4 pt-3 border-t border-[#D9E7E3] space-y-2">
                  <p className="text-[11px] font-bold uppercase tracking-wider text-[#5C8374] flex items-center gap-1">
                    <BookOpen className="w-3.5 h-3.5" /> Verified Grounded Citations ({msg.citations.length})
                  </p>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    {msg.citations.map((cite, cIdx) => (
                      <div
                        key={cIdx}
                        onClick={() => setActiveCitationPopover(activeCitationPopover === cite.chunk_id ? null : cite.chunk_id)}
                        className={`p-2.5 rounded-lg border text-[11px] cursor-pointer transition-all ${
                          activeCitationPopover === cite.chunk_id
                            ? 'bg-[#EEF5F3] border-[#183D3D] shadow-xs'
                            : 'bg-[#F4F9F6] border-[#D9E7E3] hover:border-[#5C8374]'
                        }`}
                      >
                        <div className="flex items-center justify-between mb-1">
                          <span className="font-bold text-[#183D3D] flex items-center gap-1">
                            <span className="w-4 h-4 rounded bg-[#183D3D] text-white flex items-center justify-center text-[9px]">
                              {cIdx + 1}
                            </span>
                            {cite.source_id || cite.chunk_id}
                          </span>
                          <span className="font-mono text-[10px] text-[#5C8374]">
                            sim: {cite.similarity_score}
                          </span>
                        </div>
                        <p className="text-[#040D12]/80 font-medium truncate">
                          {cite.source_title}
                        </p>
                        {cite.publish_date && (
                          <p className="text-[10px] text-[#5C8374] mt-0.5">
                            Published: {cite.publish_date} {cite.section_title ? `• ${cite.section_title}` : ''}
                          </p>
                        )}
                        {activeCitationPopover === cite.chunk_id && (
                          <div className="mt-2 pt-2 border-t border-[#D9E7E3] text-[10px] font-mono text-[#183D3D] bg-white p-2 rounded border border-[#D9E7E3]">
                            <p className="font-bold text-[#5C8374] mb-1">Grounding Snippet:</p>
                            "{cite.snippet}"
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        ))}

        {/* Loading Indicator */}
        {loading && (
          <div className="flex items-start gap-2">
            <div className="bg-white border border-[#D9E7E3] rounded-2xl rounded-tl-xs p-4 shadow-xs flex items-center gap-3">
              <RefreshCw className="w-4 h-4 text-[#52C97A] animate-spin" />
              <div className="space-y-1">
                <p className="text-xs font-bold text-[#183D3D]">Retrieving Context & Gating Citations...</p>
                <p className="text-[10px] text-[#5C8374]">Evaluating cosine similarity and cross-checking claim grounding</p>
              </div>
            </div>
          </div>
        )}

        <div ref={messagesEndRef} />
      </div>

      {/* Query Input Box */}
      <div className="p-4 bg-white border-t border-[#D9E7E3]">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleSend();
          }}
          className="flex items-center gap-2"
        >
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-[#5C8374] absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={inputQuery}
              onChange={(e) => setInputQuery(e.target.value)}
              placeholder="Ask about TTPs, MITRE techniques, threat actors, or draft Sigma rules..."
              disabled={loading}
              className="w-full pl-10 pr-4 py-2.5 text-xs sm:text-sm bg-[#F4F9F6] border border-[#D9E7E3] rounded-xl focus:outline-hidden focus:border-[#183D3D] focus:bg-white text-[#040D12] placeholder-[#5C8374]/60 transition-all font-sans"
            />
          </div>
          <button
            type="submit"
            disabled={!inputQuery.trim() || loading}
            className={`px-4 py-2.5 rounded-xl font-bold text-xs flex items-center gap-1.5 transition-all shadow-sm ${
              !inputQuery.trim() || loading
                ? 'bg-[#EEF5F3] text-[#5C8374]/50 cursor-not-allowed border border-[#D9E7E3]'
                : 'bg-[#183D3D] hover:bg-[#040D12] text-white'
            }`}
          >
            <span>Query</span>
            <Send className="w-3.5 h-3.5" />
          </button>
        </form>
        <p className="text-[10px] text-[#5C8374] mt-2 text-center">
          ThreatTrace AI RAG enforces strict citation grounding. Answers will decline with an insufficient evidence notice if context is unsupported.
        </p>
      </div>
    </div>
  );
}
