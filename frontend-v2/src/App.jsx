import React, { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Navbar } from './components/layout/Navbar';
import { Sidebar } from './components/layout/Sidebar';
import { CommandPalette } from './components/layout/CommandPalette';
import { UploadScreen } from './components/screens/UploadScreen';
import { ProcessingScreen } from './components/screens/ProcessingScreen';
import { AnalysisScreen } from './components/screens/AnalysisScreen';
import { ModelReliabilityScreen } from './components/screens/ModelReliabilityScreen';
import { ChatScreen } from './components/screens/ChatScreen';
import { ToastProvider, useToast } from './components/ui/Toast';

export function App() {
  const [currentScreen, setCurrentScreen] = useState('upload'); // 'upload' | 'processing' | 'analysis' | 'reliability' | 'chat'
  const [session, setSession] = useState(null);
  const [reportData, setReportData] = useState(null);
  const [targetTab, setTargetTab] = useState(null);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);

  // Global Cmd+K / Ctrl+K listener
  useEffect(() => {
    const handleKeyDown = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault();
        setCommandPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const handleAnalysisStarted = (newSession) => {
    setSession(newSession);
    setCurrentScreen('processing');
  };

  const handleProcessingComplete = (finalData) => {
    setReportData(finalData);
    setCurrentScreen('analysis');
  };

  const handleReset = () => {
    setSession(null);
    setReportData(null);
    setCurrentScreen('upload');
  };

  const handleNavigate = (screen) => {
    if (screen === 'upload') {
      setCurrentScreen('upload');
    } else if (screen === 'processing' && session) {
      setCurrentScreen('processing');
    } else if (screen === 'analysis') {
      setCurrentScreen('analysis');
    } else if (screen === 'reliability') {
      setCurrentScreen('reliability');
    } else if (screen === 'chat') {
      setCurrentScreen('chat');
    }
  };

  const handleSelectTab = (tabId) => {
    setTargetTab(tabId);
    setCurrentScreen('analysis');
  };

  const handleLoadDemoReport = async () => {
    try {
      const res = await fetch('/api/graph/report/ThreatTrace_AI_Attribution_Test_Report_Multi_Actor.pdf');
      if (res.ok) {
        const data = await res.json();
        setReportData({
          report: {
            title: 'MULTI-ACTOR ATTRIBUTION TEST CASE (CTI-2026-0920-MA01)',
            filename: 'ThreatTrace_AI_Attribution_Test_Report_Multi_Actor.pdf',
            techniques: [
              { technique_id: 'T1566.002', technique_name: 'Phishing: Spearphishing Link', tactic: 'Initial Access', confidence: 0.94, evidence: 'Credential-harvesting link delivered via targeted email' },
              { technique_id: 'T1059.001', technique_name: 'Command and Scripting Interpreter: PowerShell', tactic: 'Execution', confidence: 0.92, evidence: 'Encoded PowerShell command executed after suspicious login' },
              { technique_id: 'T1003', technique_name: 'OS Credential Dumping', tactic: 'Credential Access', confidence: 0.82, evidence: 'Credential-related process and file access detected on workstation' },
              { technique_id: 'T1021', technique_name: 'Remote Services', tactic: 'Lateral Movement', confidence: 0.78, evidence: 'Remote service connection from HR-WS-023 to internal FILE-SRV-04' },
              { technique_id: 'T1560', technique_name: 'Archive Collected Data', tactic: 'Collection', confidence: 0.74, evidence: 'Archive file created in temporary directory before isolation' }
            ]
          }
        });
        setSession({ jobId: 'demo_multi_actor' });
        setCurrentScreen('analysis');
      }
    } catch (err) {
      console.warn('Could not load demo report:', err);
    }
  };

  return (
    <ToastProvider>
      <div className="min-h-screen flex flex-col bg-surface text-on-surface">
        {/* Top Navigation */}
        <Navbar
          currentScreen={currentScreen}
          onNavigate={handleNavigate}
          sessionActive={Boolean(session)}
          onOpenCommandPalette={() => setCommandPaletteOpen(true)}
        />

        <div className="flex-1 flex">
          {/* Sidebar */}
          <Sidebar
            currentScreen={currentScreen}
            onNavigate={handleNavigate}
            sessionActive={Boolean(session)}
            currentJobId={session?.jobId}
            onOpenCommandPalette={() => setCommandPaletteOpen(true)}
          />

          {/* Main Content Area with Animated Page Transitions */}
          <main className="flex-1 p-4 sm:p-6 lg:p-8 overflow-y-auto max-w-7xl mx-auto w-full">
            <AnimatePresence mode="wait">
              {currentScreen === 'upload' && (
                <motion.div
                  key="upload"
                  initial={{ opacity: 0, y: 8 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -8 }}
                  transition={{ duration: 0.18, ease: 'easeOut' }}
                >
                  <UploadScreen onAnalysisStarted={handleAnalysisStarted} />
                </motion.div>
              )}

              {currentScreen === 'processing' && session && (
                <motion.div
                  key="processing"
                  initial={{ opacity: 0, y: 8 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -8 }}
                  transition={{ duration: 0.18, ease: 'easeOut' }}
                >
                  <ProcessingScreen
                    session={session}
                    onComplete={handleProcessingComplete}
                    onCancel={handleReset}
                  />
                </motion.div>
              )}

              {currentScreen === 'analysis' && (
                <motion.div
                  key="analysis"
                  initial={{ opacity: 0, y: 8 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -8 }}
                  transition={{ duration: 0.18, ease: 'easeOut' }}
                >
                  <AnalysisScreen
                    session={session}
                    reportData={reportData}
                    initialTab={targetTab}
                    onReset={handleReset}
                    onNavigate={handleNavigate}
                  />
                </motion.div>
              )}

              {currentScreen === 'chat' && (
                <motion.div
                  key="chat"
                  initial={{ opacity: 0, y: 8 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -8 }}
                  transition={{ duration: 0.18, ease: 'easeOut' }}
                >
                  <ChatScreen />
                </motion.div>
              )}

              {currentScreen === 'reliability' && (
                <motion.div
                  key="reliability"
                  initial={{ opacity: 0, y: 8 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -8 }}
                  transition={{ duration: 0.18, ease: 'easeOut' }}
                >
                  <ModelReliabilityScreen />
                </motion.div>
              )}
            </AnimatePresence>
          </main>
        </div>

        {/* Global Command Palette Modal */}
        <CommandPalette
          isOpen={commandPaletteOpen}
          onClose={() => setCommandPaletteOpen(false)}
          onNavigate={handleNavigate}
          onSelectTab={handleSelectTab}
          onLoadDemoReport={handleLoadDemoReport}
        />
      </div>
    </ToastProvider>
  );
}

export default App;
