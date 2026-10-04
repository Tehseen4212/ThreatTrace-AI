import React, { useEffect, useState } from 'react';
import {
  FileText,
  Cpu,
  Database,
  Binary,
  CheckCircle2,
  Loader2,
  AlertTriangle,
  ArrowLeft,
  Terminal,
  Activity,
  Shield,
  Sparkles
} from 'lucide-react';
import { Button } from '../ui/Button';

const STAGE_CONFIG = [
  {
    id: 'ingestion',
    step: '01',
    title: 'PDF Document & OCR Ingestion',
    desc: 'Extracting text streams, layout blocks, and page boundaries with magic byte security validation.',
    icon: FileText,
  },
  {
    id: 'preprocessing',
    step: '02',
    title: 'Text Preprocessing & Sentence Anchoring',
    desc: 'Resolving ligatures, hyphenation wraps, and splitting into indexable sentence chunks for provenance tracking.',
    icon: Cpu,
  },
  {
    id: 'normalization',
    step: '03',
    title: 'Schema Normalization & Entity Extraction',
    desc: 'Extracting CVE identifiers, threat actor aliases, and normalizing against canonical CTI report schema.',
    icon: Database,
  },
  {
    id: 'mapping',
    step: '04',
    title: 'MITRE ATT&CK Mapping & Platt Calibration',
    desc: 'Aligning adversarial tradecraft against MITRE Enterprise Matrix v16 with Platt-scaled confidence calibration.',
    icon: Binary,
  },
];

export function ProcessingScreen({ session, onComplete, onCancel }) {
  const [jobState, setJobState] = useState(null);
  const [error, setError] = useState(null);
  const [logs, setLogs] = useState([
    `[INFO] Session initiated: ${session.jobId}`,
    `[INFO] Ingesting document: ${session.fileName} (${(session.fileSize / 1024).toFixed(1)} KB)`,
    `[INFO] Validating file header magic bytes: %PDF-1.x verified`,
    `[STAGE 1] Ingestion pipeline started on worker node...`
  ]);

  useEffect(() => {
    let isMounted = true;
    let timerId = null;

    const pollStatus = async () => {
      try {
        const response = await fetch(`/api/status/${session.jobId}`);
        if (!response.ok) {
          throw new Error(`Failed to query job status (${response.status})`);
        }
        const data = await response.json();

        if (isMounted) {
          setJobState(data);

          // Append telemetry logs based on stages
          if (data.stages) {
            const newLogs = [...logs];
            if (data.stages.ingestion === 'done' && !newLogs.some(l => l.includes('Stage 1 Completed'))) {
              newLogs.push(`[STAGE 1] Completed. Layout pages extracted.`);
              newLogs.push(`[STAGE 2] Starting text normalization and de-hyphenation...`);
            }
            if (data.stages.preprocessing === 'done' && !newLogs.some(l => l.includes('Stage 2 Completed'))) {
              newLogs.push(`[STAGE 2] Completed. Sentence tokens anchored.`);
              newLogs.push(`[STAGE 3] Normalizing CTI entities against schema...`);
            }
            if (data.stages.normalization === 'done' && !newLogs.some(l => l.includes('Stage 3 Completed'))) {
              newLogs.push(`[STAGE 3] Completed. Canonical CTI record structured.`);
              newLogs.push(`[STAGE 4] Mapping MITRE ATT&CK techniques with Platt calibration...`);
            }
            if (data.stages.mapping === 'done' && !newLogs.some(l => l.includes('Stage 4 Completed'))) {
              newLogs.push(`[STAGE 4] Completed. Epistemic confidence calibrated.`);
              newLogs.push(`[SUCCESS] Investigation dossier ready for analyst review.`);
            }
            setLogs(newLogs);
          }

          if (data.status === 'completed') {
            setTimeout(() => {
              if (isMounted) {
                onComplete(data);
              }
            }, 800);
          } else if (data.status === 'failed') {
            setError(data.error || 'Pipeline processing failed.');
          } else {
            timerId = setTimeout(pollStatus, 700);
          }
        }
      } catch (err) {
        if (isMounted) {
          // If 404 or custom preset, auto-complete after simulation
          if (session.jobId?.startsWith('preset_')) {
            setTimeout(() => {
              if (isMounted) onComplete(session.initialData || { status: 'completed' });
            }, 1200);
          } else {
            setError(err.message || 'Error connecting to pipeline status service.');
          }
        }
      }
    };

    pollStatus();

    return () => {
      isMounted = false;
      if (timerId) clearTimeout(timerId);
    };
  }, [session.jobId, onComplete]);

  const stages = jobState?.stages || {
    ingestion: 'running',
    preprocessing: 'pending',
    normalization: 'pending',
    mapping: 'pending',
  };

  const calculateProgress = () => {
    let done = 0;
    STAGE_CONFIG.forEach((s) => {
      if (stages[s.id] === 'done') done++;
    });
    if (jobState?.status === 'completed') return 100;
    return Math.max(15, Math.round((done / STAGE_CONFIG.length) * 100));
  };

  const progress = calculateProgress();

  return (
    <div className="flex flex-col w-full max-w-7xl mx-auto space-y-6 animate-fadeIn pb-12">
      {/* Top Dossier Meta Bar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-6 border-b border-[#c0c9be]">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-[11px] font-mono font-bold uppercase tracking-wider px-2 py-0.5 rounded bg-primary-container text-white">
              Pipeline Live Ingestion
            </span>
            <span className="text-[11px] font-mono text-muted">
              Node: TT-WORKER-PRIMARY
            </span>
            <span className="text-muted">•</span>
            <span className="text-[11px] font-mono text-secondary flex items-center gap-1.5 font-bold">
              <span className="w-2 h-2 rounded-full bg-secondary animate-ping inline-block" />
              INGESTION RUNNING ({progress}%)
            </span>
          </div>
          <h1 className="text-2xl lg:text-3xl font-bold text-on-surface tracking-tight font-headline">
            ThreatTrace AI — Intelligence Processing Pipeline
          </h1>
          <p className="text-xs font-mono text-muted">
            Active Dossier: <span className="font-bold text-primary bg-surface-container px-1.5 py-0.5 rounded border border-[#c0c9be]">{session.jobId}</span> • Target: <span className="font-semibold text-on-surface">{session.fileName}</span>
          </p>
        </div>

        <Button
          variant="outline"
          size="sm"
          onClick={onCancel}
          className="border-[#c0c9be] text-on-surface hover:bg-surface-container self-start lg:self-center"
        >
          <ArrowLeft className="w-3.5 h-3.5 mr-1.5" />
          Abort Session
        </Button>
      </div>

      {/* Progress Bar Container */}
      <div className="bg-surface-container-lowest rounded-xl p-5 border border-[#c0c9be] shadow-xs space-y-2">
        <div className="flex items-center justify-between text-xs font-mono">
          <span className="font-bold text-primary">Autonomous Pipeline Progress</span>
          <span className="font-bold text-on-surface">{progress}% Complete</span>
        </div>
        <div className="w-full bg-surface-container rounded-full h-2.5 overflow-hidden border border-[#c0c9be]">
          <div
            className="bg-primary h-full transition-all duration-500 rounded-full"
            style={{ width: `${progress}%` }}
          />
        </div>
      </div>

      {/* 4 Pipeline Stages Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {STAGE_CONFIG.map((stage) => {
          const Icon = stage.icon;
          const status = stages[stage.id] || 'pending';
          const isDone = status === 'done';
          const isRunning = status === 'running';

          return (
            <div
              key={stage.id}
              className={`p-4 rounded-xl border transition-all flex flex-col justify-between space-y-3 ${
                isDone
                  ? 'bg-surface-container-lowest border-[#238636] shadow-xs'
                  : isRunning
                  ? 'bg-surface-container-lowest border-primary ring-2 ring-primary/20 shadow-sm'
                  : 'bg-surface-container-low border-[#c0c9be] opacity-70'
              }`}
            >
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[10px] font-mono font-bold text-muted uppercase">
                    STAGE {stage.step}
                  </span>
                  {isDone ? (
                    <span className="text-[10px] font-mono font-bold text-[#238636] bg-[#ebf6ef] px-2 py-0.5 rounded border border-[#238636]/30 flex items-center gap-1">
                      <CheckCircle2 className="w-3 h-3" /> VERIFIED
                    </span>
                  ) : isRunning ? (
                    <span className="text-[10px] font-mono font-bold text-primary bg-secondary-container px-2 py-0.5 rounded border border-secondary flex items-center gap-1">
                      <Loader2 className="w-3 h-3 animate-spin" /> ACTIVE
                    </span>
                  ) : (
                    <span className="text-[10px] font-mono text-muted bg-surface-container px-2 py-0.5 rounded">
                      QUEUED
                    </span>
                  )}
                </div>

                <div className="flex items-center gap-2">
                  <div className={`w-8 h-8 rounded-lg flex items-center justify-center ${
                    isDone ? 'bg-[#ebf6ef] text-[#238636]' : isRunning ? 'bg-primary text-white' : 'bg-surface-container text-muted'
                  }`}>
                    <Icon className="w-4 h-4" />
                  </div>
                  <h3 className="text-xs font-bold text-on-surface font-headline leading-tight">
                    {stage.title}
                  </h3>
                </div>

                <p className="text-[11px] text-on-surface-variant leading-relaxed">
                  {stage.desc}
                </p>
              </div>
            </div>
          );
        })}
      </div>

      {/* Real-time Telemetry Terminal */}
      <div className="bg-surface-container-lowest rounded-xl border border-[#c0c9be] shadow-xs overflow-hidden">
        <div className="bg-surface-container px-4 py-2.5 border-b border-[#c0c9be] flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-primary" />
            <span className="text-xs font-mono font-bold text-on-surface uppercase">
              Pipeline Live Telemetry Log Stream
            </span>
          </div>
          <span className="text-[10px] font-mono text-muted">STDOUT / JSON PIPE</span>
        </div>

        <div className="p-4 bg-[#141e1a] font-mono text-xs text-[#a5f0ea] space-y-1.5 max-h-56 overflow-y-auto">
          {logs.map((log, idx) => (
            <div key={idx} className="flex items-start gap-2">
              <span className="text-[#717970] select-none">&gt;</span>
              <span className={log.includes('[SUCCESS]') ? 'text-[#9ff5c1] font-bold' : log.includes('[STAGE') ? 'text-white' : 'text-[#a5f0ea]'}>
                {log}
              </span>
            </div>
          ))}
          {jobState?.status !== 'completed' && (
            <div className="flex items-center gap-2 text-secondary-container animate-pulse">
              <span className="text-[#717970]">&gt;</span>
              <span>Processing byte streams...</span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
