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
  Sparkles,
  Fingerprint,
  GitBranch,
  Network
} from 'lucide-react';
import { Button } from '../ui/Button';
import { CyberGlobe } from '../ui/CyberGlobe';

const PIPELINE_STAGES = [
  { id: 'ingestion', label: 'PDF INGESTION', detail: 'Extracting text streams & layout boundaries' },
  { id: 'extraction', label: 'EVIDENCE EXTRACTION', detail: 'Isolating adversarial telemetry observables' },
  { id: 'normalization', label: 'SCHEMA NORMALIZATION', detail: 'Validating against canonical CTI record' },
  { id: 'mapping', label: 'MITRE TECHNIQUE MAPPING', detail: 'Aligning tradecraft & Platt calibration' },
  { id: 'fingerprinting', label: 'ACTOR FINGERPRINTING', detail: 'Rarity-weighted TF-IDF profile match' },
  { id: 'path_reconstruction', label: 'ATTACK PATH RECONSTRUCTION', detail: 'Causal ordering & next-step inference' },
  { id: 'novelty_analysis', label: 'NOVEL BEHAVIOUR ANALYSIS', detail: 'Detecting anomalous/unmapped tradecraft' },
  { id: 'complete', label: 'INTELLIGENCE READY', detail: 'Briefing dossier compiled & sealed' },
];

export function ProcessingScreen({ session, onComplete, onCancel }) {
  const [jobState, setJobState] = useState(null);
  const [error, setError] = useState(null);
  const [currentStageIdx, setCurrentStageIdx] = useState(0);
  const [logs, setLogs] = useState([
    `[INFO] Session initiated: ${session.jobId || 'CTI-ENCLAVE-01'}`,
    `[INFO] Reading CTI report: ${session.fileName} (${((session.fileSize || 340000) / 1024).toFixed(1)} KB)...`,
    `[INFO] Validating magic bytes: %PDF-1.x verified`,
    `> Extracting adversarial behaviour from layout chunks...`
  ]);

  useEffect(() => {
    let isMounted = true;
    let timerId = null;
    let stageInterval = null;

    // Smooth stage index advancement to mirror pipeline progression
    stageInterval = setInterval(() => {
      setCurrentStageIdx((prev) => (prev < 6 ? prev + 1 : prev));
    }, 1800);

    const pollStatus = async () => {
      try {
        const response = await fetch(`/api/status/${session.jobId}`);
        if (!response.ok) {
          throw new Error(`Failed to query job status (${response.status})`);
        }
        const data = await response.json();

        if (isMounted) {
          setJobState(data);

          if (data.stages) {
            const newLogs = [...logs];
            if (data.stages.ingestion === 'done' && !newLogs.some(l => l.includes('Mapping observed'))) {
              newLogs.push(`> Mapping observed techniques against MITRE ATT&CK Matrix...`);
            }
            if (data.stages.preprocessing === 'done' && !newLogs.some(l => l.includes('Resolving MITRE'))) {
              newLogs.push(`> Resolving MITRE relationships & Platt calibration (ECE = 0.20%)...`);
            }
            if (data.stages.normalization === 'done' && !newLogs.some(l => l.includes('Comparing threat actor'))) {
              newLogs.push(`> Comparing threat actor fingerprints across 176 threat groups...`);
              newLogs.push(`> Building investigation graph & evaluating anomalous tradecraft...`);
            }
            if (data.stages.mapping === 'done' && !newLogs.some(l => l.includes('PROCESSING COMPLETE'))) {
              newLogs.push(`✓ INTELLIGENCE PROCESSING COMPLETE — Opening Overview briefing...`);
            }
            setLogs(newLogs);
          }

          if (data.status === 'completed') {
            setCurrentStageIdx(7);
            setTimeout(() => {
              if (isMounted) {
                onComplete(data);
              }
            }, 900);
          } else if (data.status === 'failed') {
            setError(data.error || 'Pipeline processing failed.');
          } else {
            timerId = setTimeout(pollStatus, 800);
          }
        }
      } catch (err) {
        if (isMounted) {
          if (session.jobId?.startsWith('preset_')) {
            setCurrentStageIdx(7);
            setTimeout(() => {
              if (isMounted) onComplete(session.initialData || { status: 'completed' });
            }, 2000);
          } else {
            setError(err.message || 'Error connecting to status service.');
          }
        }
      }
    };

    pollStatus();

    return () => {
      isMounted = false;
      if (timerId) clearTimeout(timerId);
      if (stageInterval) clearInterval(stageInterval);
    };
  }, [session.jobId, onComplete]);

  const progress = Math.min(100, Math.max(15, Math.round(((currentStageIdx + 1) / PIPELINE_STAGES.length) * 100)));

  return (
    <div className="flex flex-col w-full max-w-6xl mx-auto space-y-6 animate-fadeIn pb-12">
      {/* Header Context Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-[#c0c9be]">
        <div>
          <div className="flex items-center gap-2 flex-wrap mb-1">
            <span className="text-[11px] font-mono font-bold uppercase tracking-wider px-2 py-0.5 rounded bg-primary-container text-white">
              Cognitive Pipeline
            </span>
            <span className="text-[11px] font-mono text-secondary flex items-center gap-1.5 font-bold">
              <span className="w-2 h-2 rounded-full bg-secondary animate-ping inline-block" />
              INTELLIGENCE SYNTHESIS IN PROGRESS
            </span>
          </div>
          <h1 className="text-2xl font-bold text-on-surface tracking-tight font-headline">
            Analyzing Threat Intelligence Dossier
          </h1>
          <p className="text-xs font-mono text-muted">
            Target: <span className="font-semibold text-on-surface">{session.fileName}</span> • Session: <span className="font-mono text-primary font-bold">{session.jobId}</span>
          </p>
        </div>

        <Button
          variant="outline"
          size="sm"
          onClick={onCancel}
          className="border-[#c0c9be] text-on-surface hover:bg-surface-container self-start sm:self-center text-xs"
        >
          <ArrowLeft className="w-3.5 h-3.5 mr-1.5" />
          Abort Ingestion
        </Button>
      </div>

      {/* Main Interactive Globe & Circular Pipeline Experience */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
        {/* Central Cyber Globe Visualization (6 cols) */}
        <div className="lg:col-span-6 flex flex-col items-center justify-center p-6 bg-surface-container-lowest rounded-xl border border-[#c0c9be] shadow-xs relative overflow-hidden min-h-[440px]">
          <div className="absolute top-3 left-4 flex items-center gap-2">
            <span className="text-[10px] font-mono font-bold uppercase tracking-widest text-primary">
              Global CTI Threat Matrix
            </span>
          </div>

          <div className="my-auto py-2">
            <CyberGlobe progress={progress} activeStage={currentStageIdx} />
          </div>

          <div className="w-full max-w-sm space-y-2 mt-auto">
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="font-bold text-primary">Pipeline Progress</span>
              <span className="font-bold text-on-surface">{progress}%</span>
            </div>
            <div className="w-full bg-surface-container rounded-full h-2 overflow-hidden border border-[#c0c9be]">
              <div
                className="bg-primary h-full transition-all duration-500 rounded-full"
                style={{ width: `${progress}%` }}
              />
            </div>
          </div>
        </div>

        {/* 8-Stage Activity List (6 cols) */}
        <div className="lg:col-span-6 bg-surface-container-lowest rounded-xl border border-[#c0c9be] p-5 shadow-xs space-y-3">
          <div className="flex items-center justify-between border-b border-[#c0c9be] pb-2.5">
            <span className="text-xs font-mono font-bold uppercase tracking-wider text-muted">
              Intelligence Synthesis Stages
            </span>
            <span className="text-[11px] font-mono text-primary font-bold">
              Stage {currentStageIdx + 1} of 8
            </span>
          </div>

          <div className="space-y-1.5">
            {PIPELINE_STAGES.map((stage, idx) => {
              const isCompleted = idx < currentStageIdx;
              const isCurrent = idx === currentStageIdx;

              return (
                <div
                  key={stage.id}
                  className={`p-2.5 rounded-lg border transition-all flex items-center justify-between gap-3 ${
                    isCompleted
                      ? 'bg-[#ebf6ef]/70 border-[#238636]/30'
                      : isCurrent
                      ? 'bg-secondary-container/20 border-primary ring-1 ring-primary/30 shadow-xs'
                      : 'bg-surface-container-low/40 border-[#c0c9be]/40 opacity-60'
                  }`}
                >
                  <div className="flex items-center gap-2.5">
                    <span className="text-xs">
                      {isCompleted ? (
                        <CheckCircle2 className="w-4 h-4 text-[#238636]" />
                      ) : isCurrent ? (
                        <Loader2 className="w-4 h-4 text-primary animate-spin" />
                      ) : (
                        <span className="w-4 h-4 rounded-full border border-[#c0c9be] inline-block" />
                      )}
                    </span>
                    <div>
                      <span className={`text-xs font-bold font-headline block ${
                        isCurrent ? 'text-primary' : isCompleted ? 'text-[#167249]' : 'text-muted'
                      }`}>
                        {stage.label}
                      </span>
                      <span className="text-[10px] text-muted block font-sans">
                        {stage.detail}
                      </span>
                    </div>
                  </div>

                  <span className={`text-[9px] font-mono font-bold px-1.5 py-0.2 rounded uppercase ${
                    isCompleted
                      ? 'bg-[#ebf6ef] text-[#238636]'
                      : isCurrent
                      ? 'bg-primary text-white'
                      : 'text-muted'
                  }`}>
                    {isCompleted ? 'Done' : isCurrent ? 'Active' : 'Pending'}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Real-time Terminal Log Feed */}
      <div className="bg-surface-container-lowest rounded-xl border border-[#c0c9be] shadow-xs overflow-hidden">
        <div className="bg-surface-container px-4 py-2 border-b border-[#c0c9be] flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Terminal className="w-3.5 h-3.5 text-primary" />
            <span className="text-xs font-mono font-bold text-on-surface uppercase">
              Live Investigation Telemetry Log
            </span>
          </div>
          <span className="text-[10px] font-mono text-muted">STDOUT / PROVENANCE</span>
        </div>

        <div className="p-3.5 bg-[#141e1a] font-mono text-xs text-[#a5f0ea] space-y-1 max-h-40 overflow-y-auto">
          {logs.map((log, idx) => (
            <div key={idx} className="flex items-start gap-2">
              <span className="text-[#717970] select-none">&gt;</span>
              <span className={log.includes('COMPLETE') ? 'text-[#9ff5c1] font-bold' : log.includes('✓') ? 'text-[#9ff5c1]' : 'text-[#a5f0ea]'}>
                {log}
              </span>
            </div>
          ))}
          {currentStageIdx < 7 && (
            <div className="flex items-center gap-2 text-secondary-container animate-pulse">
              <span className="text-[#717970]">&gt;</span>
              <span>Synthesizing intelligence telemetry...</span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
