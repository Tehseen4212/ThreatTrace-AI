/**
 * ThreatTrace AI — Presentation-Ready SOC Frontend Application Logic
 * Integrates 3-Screen Workflow (Upload -> Loading -> Results) with Python CTI Pipeline
 */

document.addEventListener('DOMContentLoaded', () => {
    // --------------------------------------------------------------------------
    // Screen Navigation Elements
    // --------------------------------------------------------------------------
    const screenUpload = document.getElementById('screen-upload');
    const screenLoading = document.getElementById('screen-loading');
    const screenResults = document.getElementById('screen-results');
    const newAnalysisBtn = document.getElementById('new-analysis-btn');

    // Ingestion Elements
    const dropZone = document.getElementById('drop-zone');
    const fileInput = document.getElementById('file-input');
    const dropZonePrompt = document.getElementById('drop-zone-prompt');
    const selectedFileView = document.getElementById('selected-file-view');
    const selectedFilename = document.getElementById('selected-filename');
    const selectedFilesize = document.getElementById('selected-filesize');
    const removeFileBtn = document.getElementById('remove-file-btn');
    const analyzeBtn = document.getElementById('analyze-btn');

    // Global Error Banner
    const errorBanner = document.getElementById('error-banner');
    const errorTitle = document.getElementById('error-title');
    const errorMessage = document.getElementById('error-message');

    // Loading / Uplink Elements
    const uplinkPercentage = document.getElementById('uplink-percentage');
    const uplinkPhaseTag = document.getElementById('uplink-phase-tag');
    const uplinkStageMsg = document.getElementById('uplink-stage-message');
    const uplinkProgressBar = document.getElementById('uplink-progress-bar');
    const uplinkTerminalFeed = document.getElementById('uplink-terminal-feed');
    const uplinkTopStatus = document.getElementById('uplink-top-status');
    const uplinkTargetFile = document.getElementById('uplink-target-file');

    // Findings Elements
    const findingsContainer = document.getElementById('findings-container');
    const resReportId = document.getElementById('res-report-id');
    const resStatus = document.getElementById('res-status');
    const resThreatActor = document.getElementById('res-threat-actor');
    const resTechniqueCount = document.getElementById('res-technique-count');
    const resFilenameTag = document.getElementById('res-filename-tag');
    const resTitle = document.getElementById('res-title');
    const resOrg = document.getElementById('res-org');
    const resDate = document.getElementById('res-date');
    const resSourceUrl = document.getElementById('res-source-url');
    const resActorsList = document.getElementById('res-actors-list');
    const techniquesList = document.getElementById('techniques-list');
    const techniquesCountBadge = document.getElementById('techniques-count-badge');
    const noTechniquesMsg = document.getElementById('no-techniques-msg');

    // Pipeline Trace Elements
    const traceStage1 = document.getElementById('trace-stage-1');
    const traceStage2 = document.getElementById('trace-stage-2');
    const traceStage3 = document.getElementById('trace-stage-3');
    const traceStage4 = document.getElementById('trace-stage-4');

    let currentSelectedFile = null;

    // --------------------------------------------------------------------------
    // Screen State Management (Screen 1 -> Screen 2 -> Screen 3)
    // --------------------------------------------------------------------------
    function showScreen(screenId) {
        const screens = [
            { id: 'screen-upload', el: screenUpload },
            { id: 'screen-loading', el: screenLoading },
            { id: 'screen-results', el: screenResults }
        ];

        screens.forEach(({ id, el }) => {
            if (!el) return;
            if (id === screenId) {
                el.classList.remove('hidden');
                el.classList.add('active');
            } else {
                el.classList.add('hidden');
                el.classList.remove('active');
            }
        });

        window.scrollTo({ top: 0, behavior: 'smooth' });
    }

    if (newAnalysisBtn) {
        newAnalysisBtn.addEventListener('click', () => {
            clearSelectedFile();
            hideError();
            showScreen('screen-upload');
        });
    }

    // --------------------------------------------------------------------------
    // File Selection & Drag-and-Drop Handlers
    // --------------------------------------------------------------------------
    dropZone.addEventListener('click', (e) => {
        if (e.target !== removeFileBtn) {
            fileInput.click();
        }
    });

    dropZone.addEventListener('dragover', (e) => {
        e.preventDefault();
        dropZone.classList.add('dragover');
    });

    dropZone.addEventListener('dragleave', () => {
        dropZone.classList.remove('dragover');
    });

    dropZone.addEventListener('drop', (e) => {
        e.preventDefault();
        dropZone.classList.remove('dragover');
        if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
            handleFileSelection(e.dataTransfer.files[0]);
        }
    });

    fileInput.addEventListener('change', (e) => {
        if (e.target.files && e.target.files.length > 0) {
            handleFileSelection(e.target.files[0]);
        }
    });

    removeFileBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        clearSelectedFile();
    });

    function formatFileSize(bytes) {
        if (!bytes || bytes === 0) return '0 Bytes';
        const k = 1024;
        const sizes = ['Bytes', 'KB', 'MB', 'GB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
    }

    function handleFileSelection(file) {
        hideError();
        if (!file.name.toLowerCase().endsWith('.pdf')) {
            showError('Invalid File Format', 'Please select a valid PDF file (.pdf). Other formats are not supported.');
            clearSelectedFile();
            return;
        }

        currentSelectedFile = file;
        selectedFilename.textContent = file.name;
        selectedFilesize.textContent = formatFileSize(file.size);

        dropZonePrompt.classList.add('hidden');
        selectedFileView.classList.remove('hidden');
        analyzeBtn.disabled = false;
    }

    function clearSelectedFile() {
        currentSelectedFile = null;
        fileInput.value = '';
        selectedFilename.textContent = '';
        selectedFilesize.textContent = '';

        dropZonePrompt.classList.remove('hidden');
        selectedFileView.classList.add('hidden');
        analyzeBtn.disabled = true;
    }

    function showError(title, message) {
        errorTitle.textContent = title;
        errorMessage.textContent = message;
        errorBanner.classList.remove('hidden');
    }

    function hideError() {
        errorBanner.classList.add('hidden');
    }

    // --------------------------------------------------------------------------
    // Uplink Sequence Loading Animation Controller
    // --------------------------------------------------------------------------
    const UPLINK_PHASES = [
        {
            threshold: 0,
            tag: "STAGE 01/04",
            message: "INITIALIZING THREATTRACE CORE",
            log: "> [Stage 1/4] Initializing CTI ingestion"
        },
        {
            threshold: 15,
            tag: "STAGE 01/04",
            message: "INGESTING CTI REPORT",
            log: "> [Stage 1/4] Extracting PDF pages"
        },
        {
            threshold: 32,
            tag: "STAGE 02/04",
            message: "EXTRACTING THREAT INTELLIGENCE",
            log: "> [Stage 2/4] Preprocessing extracted text"
        },
        {
            threshold: 50,
            tag: "STAGE 02/04",
            message: "PREPROCESSING REPORT DATA",
            log: "> [Stage 2/4] Normalizing text artifacts"
        },
        {
            threshold: 66,
            tag: "STAGE 03/04",
            message: "NORMALIZING CTI REPORT",
            log: "> [Stage 3/4] Validating report schema"
        },
        {
            threshold: 78,
            tag: "STAGE 03/04",
            message: "RESOLVING PROVENANCE",
            log: "> [Stage 3/4] Resolving report provenance"
        },
        {
            threshold: 88,
            tag: "STAGE 04/04",
            message: "MAPPING MITRE ATT&CK TECHNIQUES",
            log: "> [Stage 4/4] Evaluating MITRE ATT&CK techniques"
        },
        {
            threshold: 94,
            tag: "STAGE 04/04",
            message: "VALIDATING INTELLIGENCE",
            log: "> [Stage 4/4] Validating evidence context"
        },
        {
            threshold: 100,
            tag: "COMPLETE",
            message: "ANALYSIS COMPLETE",
            log: "> [SUCCESS] Intelligence package ready for display."
        }
    ];

    let uplinkAnimationTimer = null;
    let currentUplinkPercent = 0;
    let targetUplinkPercent = 0;
    let activePhaseIndex = -1;
    let loggedPhases = new Set();

    function scrambleText(element, finalString, duration = 250) {
        if (!element) return;
        const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_#$&%';
        const length = finalString.length;
        let iteration = 0;
        const totalSteps = 8;
        const intervalTime = duration / totalSteps;

        clearInterval(element._scrambleTimer);
        element._scrambleTimer = setInterval(() => {
            element.textContent = finalString
                .split('')
                .map((char, index) => {
                    if (char === ' ' || char === ':' || char === '/') return char;
                    if (index < (iteration / totalSteps) * length) {
                        return finalString[index];
                    }
                    return chars[Math.floor(Math.random() * chars.length)];
                })
                .join('');

            iteration++;
            if (iteration >= totalSteps) {
                clearInterval(element._scrambleTimer);
                element.textContent = finalString;
            }
        }, intervalTime);
    }

    function addTerminalLine(text, isHighlight = false) {
        if (!uplinkTerminalFeed) return;
        
        // Dim prior lines
        const prevLines = uplinkTerminalFeed.querySelectorAll('.term-line');
        prevLines.forEach(l => l.classList.remove('active'));

        const line = document.createElement('div');
        line.className = 'term-line' + (isHighlight ? ' highlight' : ' active');
        line.textContent = text;
        uplinkTerminalFeed.appendChild(line);

        // Keep maximum 4 lines in DOM to strictly prevent any overflow or clipping
        while (uplinkTerminalFeed.children.length > 4) {
            uplinkTerminalFeed.removeChild(uplinkTerminalFeed.firstChild);
        }
    }

    function updateUplinkUI(percent) {
        const rounded = Math.min(100, Math.max(0, Math.floor(percent)));
        if (uplinkPercentage) {
            uplinkPercentage.textContent = `${String(rounded).padStart(2, '0')}%`;
        }
        if (uplinkProgressBar) {
            uplinkProgressBar.style.width = `${percent}%`;
        }

        let currentPhase = UPLINK_PHASES[0];
        let phaseIdx = 0;
        for (let i = UPLINK_PHASES.length - 1; i >= 0; i--) {
            if (percent >= UPLINK_PHASES[i].threshold) {
                currentPhase = UPLINK_PHASES[i];
                phaseIdx = i;
                break;
            }
        }

        if (phaseIdx !== activePhaseIndex) {
            activePhaseIndex = phaseIdx;
            if (uplinkPhaseTag) {
                uplinkPhaseTag.textContent = currentPhase.tag;
            }
            if (uplinkStageMsg) {
                scrambleText(uplinkStageMsg, currentPhase.message, 200);
            }
            if (!loggedPhases.has(phaseIdx)) {
                loggedPhases.add(phaseIdx);
                addTerminalLine(currentPhase.log, phaseIdx === UPLINK_PHASES.length - 1);
            }
        }
    }

    function startUplinkSequence(filename) {
        currentUplinkPercent = 0;
        targetUplinkPercent = 15;
        activePhaseIndex = -1;
        loggedPhases.clear();

        if (uplinkTargetFile) {
            uplinkTargetFile.textContent = filename ? filename.toUpperCase() : 'DOCUMENT.PDF';
        }
        if (uplinkTopStatus) {
            uplinkTopStatus.textContent = 'ACTIVE_PIPELINE';
            uplinkTopStatus.style.color = 'var(--color-green)';
        }
        if (uplinkTerminalFeed) {
            uplinkTerminalFeed.innerHTML = '';
        }

        updateUplinkUI(0);
        showScreen('screen-loading');

        clearInterval(uplinkAnimationTimer);
        const startTime = Date.now();

        uplinkAnimationTimer = setInterval(() => {
            const elapsed = Date.now() - startTime;
            
            // Incrementally advance simulated phases while backend runs
            if (targetUplinkPercent < 94) {
                if (elapsed > 300) targetUplinkPercent = 25;
                if (elapsed > 800) targetUplinkPercent = 45;
                if (elapsed > 1400) targetUplinkPercent = 65;
                if (elapsed > 2000) targetUplinkPercent = 82;
                if (elapsed > 2800) targetUplinkPercent = 94;
            }

            const delta = targetUplinkPercent - currentUplinkPercent;
            if (delta > 0) {
                currentUplinkPercent += Math.max(0.4, delta * 0.12);
                if (currentUplinkPercent > targetUplinkPercent) {
                    currentUplinkPercent = targetUplinkPercent;
                }
                updateUplinkUI(currentUplinkPercent);
            }
        }, 50);
    }

    function completeUplinkSequence() {
        return new Promise((resolve) => {
            targetUplinkPercent = 100;
            if (uplinkTopStatus) {
                uplinkTopStatus.textContent = 'PIPELINE_COMPLETE';
            }

            const completeCheckTimer = setInterval(() => {
                if (currentUplinkPercent < 100) {
                    currentUplinkPercent += 4;
                    if (currentUplinkPercent >= 100) {
                        currentUplinkPercent = 100;
                    }
                    updateUplinkUI(currentUplinkPercent);
                } else {
                    clearInterval(completeCheckTimer);
                    clearInterval(uplinkAnimationTimer);
                    
                    // Brief presentation hold on 100% complete
                    setTimeout(() => {
                        resolve();
                    }, 450);
                }
            }, 30);
        });
    }

    function stopUplinkSequenceOnError() {
        clearInterval(uplinkAnimationTimer);
    }

    // --------------------------------------------------------------------------
    // Analyze Action & Backend Request Execution
    // --------------------------------------------------------------------------
    analyzeBtn.addEventListener('click', async () => {
        if (!currentSelectedFile) return;

        hideError();
        analyzeBtn.disabled = true;
        analyzeBtn.innerHTML = '<span class="btn-icon">⏳</span><span class="btn-text">ANALYZING REPORT...</span>';

        // Transition to SCREEN 2: LOADING / UPLINK
        startUplinkSequence(currentSelectedFile.name);

        // Prepare multipart form payload
        const formData = new FormData();
        formData.append('file', currentSelectedFile);

        try {
            const response = await fetch('/api/analyze', {
                method: 'POST',
                body: formData
            });

            const result = await response.json();

            if (!response.ok || result.status !== 'success') {
                throw new Error(result.message || 'Pipeline analysis failed on the server.');
            }

            // Smoothly complete the loading animation
            await completeUplinkSequence();

            // Render Analysis Results
            renderReportResults(result.report, result.summary, currentSelectedFile.name);

            // Transition to SCREEN 3: RESULTS
            showScreen('screen-results');

        } catch (err) {
            stopUplinkSequenceOnError();
            showScreen('screen-upload');
            showError('Analysis Failed', err.message || 'An unexpected error occurred during pipeline execution.');
        } finally {
            analyzeBtn.disabled = false;
            analyzeBtn.innerHTML = '<span class="btn-icon">⚡</span><span class="btn-text">ANALYZE CTI REPORT</span>';
        }
    });

    // --------------------------------------------------------------------------
    // Dynamic Results Rendering
    // --------------------------------------------------------------------------
    function renderReportResults(report, summary, filename) {
        if (!report) {
            showError('Empty Report', 'No valid report object was returned from the analysis pipeline.');
            return;
        }

        // Top Summary Cards
        resReportId.textContent = report.report_id || 'RPT-XXX';
        resStatus.textContent = (report.text_status || 'ANALYZED').toUpperCase();
        
        const actors = report.threat_actors || [];
        const actorName = actors.length > 0 && actors[0].name ? actors[0].name : 'Unspecified';
        resThreatActor.textContent = actorName;

        const techniques = report.attack_techniques || [];
        resTechniqueCount.textContent = techniques.length;
        techniquesCountBadge.textContent = `${techniques.length} Mapped`;

        // Metadata Grid
        resFilenameTag.textContent = filename.toUpperCase();
        resTitle.textContent = report.report_title || report.source_name || 'Untitled Report';
        resOrg.textContent = report.source_organization || 'Unspecified Organization';
        resDate.textContent = report.publication_date || 'Undated';
        
        if (report.source_url) {
            resSourceUrl.href = report.source_url;
            resSourceUrl.textContent = report.source_url.length > 50 ? report.source_url.substring(0, 50) + '...' : report.source_url;
        } else {
            resSourceUrl.removeAttribute('href');
            resSourceUrl.textContent = 'No source URL provided';
        }

        // Threat Actors Badges
        resActorsList.innerHTML = '';
        if (actors.length > 0) {
            actors.forEach(actor => {
                if (actor && actor.name) {
                    const pill = document.createElement('span');
                    pill.className = 'actor-pill';
                    pill.textContent = actor.name;
                    resActorsList.appendChild(pill);
                }
            });
        } else {
            const pill = document.createElement('span');
            pill.className = 'actor-pill';
            pill.style.background = 'rgba(47, 224, 125, 0.05)';
            pill.style.color = 'var(--text-dim)';
            pill.style.borderColor = 'var(--border-subtle)';
            pill.textContent = 'No actors attributed';
            resActorsList.appendChild(pill);
        }

        // MITRE ATT&CK Techniques List
        techniquesList.innerHTML = '';
        if (techniques.length === 0) {
            noTechniquesMsg.classList.remove('hidden');
        } else {
            noTechniquesMsg.classList.add('hidden');
            techniques.forEach(tech => {
                const card = document.createElement('div');
                card.className = 'technique-finding-card';

                const techId = tech.technique_id || 'TXXXX';
                const techName = tech.technique_name || 'Unnamed Technique';
                const evidence = tech.evidence || 'No contextual evidence excerpt available.';
                const mitreUrl = `https://attack.mitre.org/techniques/${techId.replace('.', '/')}/`;

                card.innerHTML = `
                    <div class="tech-header-row">
                        <div style="display: flex; align-items: center; gap: 10px;">
                            <span class="tech-id-badge font-mono">${escapeHtml(techId)}</span>
                            <span class="tech-name">${escapeHtml(techName)}</span>
                        </div>
                        <a href="${mitreUrl}" target="_blank" rel="noopener noreferrer" class="mitre-link-btn" title="Inspect on MITRE ATT&CK">
                            View on MITRE ATT&CK ↗
                        </a>
                    </div>
                    <div class="evidence-box">
                        <div class="evidence-header">
                            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                <polyline points="4 17 10 11 4 5"></polyline>
                                <line x1="12" y1="19" x2="20" y2="19"></line>
                            </svg>
                            Source Intelligence Evidence
                        </div>
                        <div class="evidence-quote">"${escapeHtml(evidence)}"</div>
                    </div>
                `;
                techniquesList.appendChild(card);
            });
        }

        // Trace Data Lineage
        if (summary) {
            traceStage1.textContent = `${summary.raw_pdfs_found || 1} PDF(s) extracted via pypdf`;
            traceStage2.textContent = `${summary.reports_cleaned || 1} report(s) preprocessed and cleaned`;
            traceStage3.textContent = `${summary.reports_normalized || 10} catalog records validated against JSON schema`;
            traceStage4.textContent = `${summary.total_mapped_techniques || techniques.length} techniques resolved against 697 MITRE catalog entries`;
        }
    }

    function escapeHtml(str) {
        if (!str) return '';
        return str
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
    }
});
