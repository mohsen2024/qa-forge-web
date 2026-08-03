/**
 * Expert Audit Manager
 * Orchestrates the end-to-end diagnostic pipeline.
 */
export const ExpertAuditManager = {
    currentExpertPcap: null,
    currentExpertArxml: null,
    currentExpertLog: null,
    lastAuditData: null,

    initExpertAuditEvents() {
        // EA-L01 FIX: Wire drag and drop events for all three upload zones
        const makeDropzone = (id, handler) => {
            const el = document.getElementById(id);
            if (!el) return;
            el.addEventListener('dragover', (e) => {
                e.preventDefault();
                el.classList.add('dragover');
            });
            el.addEventListener('dragleave', () => el.classList.remove('dragover'));
            el.addEventListener('drop', (e) => {
                e.preventDefault();
                el.classList.remove('dragover');
                handler({ target: { files: e.dataTransfer.files } });
            });
        };

        makeDropzone('audit-pcap-drop', (e) => this.handleExpertPcapUpload(e));
        makeDropzone('audit-arxml-drop', (e) => this.handleExpertArxmlUpload(e));
        makeDropzone('audit-log-drop', (e) => this.handleExpertLogUpload(e));
    },

    handleExpertPcapUpload(e) {
        if (e.target.files.length > 0) {
            this.currentExpertPcap = e.target.files[0];
            document.getElementById('audit-pcap-name').innerText = this.currentExpertPcap.name;
            document.getElementById('audit-pcap-name').style.color = 'var(--accent)';
            document.getElementById('audit-pcap-drop').style.borderColor = 'var(--accent)';
        }
    },

    // EA-C03 FIX: Added missing handler for ARXML
    handleExpertArxmlUpload(e) {
        if (e.target.files.length > 0) {
            this.currentExpertArxml = e.target.files[0];
            document.getElementById('audit-arxml-name').innerText = this.currentExpertArxml.name;
            document.getElementById('audit-arxml-name').style.color = 'var(--proto-someip)';
            document.getElementById('audit-arxml-drop').style.borderColor = 'var(--proto-someip)';
        }
    },

    handleExpertLogUpload(e) {
        if (e.target.files.length > 0) {
            this.currentExpertLog = e.target.files[0];
            document.getElementById('audit-log-name').innerText = this.currentExpertLog.name;
            document.getElementById('audit-log-name').style.color = 'var(--proto-can)';
            document.getElementById('audit-log-drop').style.borderColor = 'var(--proto-can)';
        }
    },

    async runExpertAudit() {
        if (!this.currentExpertPcap) {
            // EA-M02 FIX: use toast instead of alert()
            if (window.app.showToast) {
                window.app.showToast("Please attach a PCAP network capture to begin the audit.", "error");
            } else {
                alert("Please attach a PCAP network capture to begin the audit.");
            }
            return;
        }

        const btn = document.getElementById('btn-start-audit');
        const progress = document.getElementById('audit-progress');
        const results = document.getElementById('audit-results');
        const status = document.getElementById('audit-status-badge');
        const progressBar = document.getElementById('audit-progress-bar');
        const stepPct = document.getElementById('audit-step-pct');

        btn.disabled = true;
        progress.style.display = 'block';
        results.style.display = 'none';
        status.innerText = 'UPLOADING...';
        status.className = 'badge badge-warning';

        // EA-H01 FIX: Indeterminate progress state during blocking fetch
        document.getElementById('audit-step-label').innerText = "Uploading files to diagnostic engine...";
        stepPct.innerText = "0%";
        progressBar.style.width = "10%";
        progressBar.style.animation = "shimmer 2s infinite linear";

        const formData = new FormData();
        formData.append('pcap_file', this.currentExpertPcap);
        if (this.currentExpertArxml) formData.append('arxml_file', this.currentExpertArxml);
        if (this.currentExpertLog) formData.append('log_file', this.currentExpertLog);
        formData.append('requirements', document.getElementById('audit-reqs').value);

        try {
            const response = await fetch('/api/expert-audit/run', {
                method: 'POST',
                body: formData
            });

            const data = await response.json();
            if (data.status === 'error') throw new Error(data.message);

            if (data.task_id) {
                // Background processing initiated
                status.innerText = 'AUDITING...';
                document.getElementById('audit-step-label').innerText = "Expert Analyzer running in background...";
                this.startPolling(data.task_id);
            } else {
                // Direct response (legacy or small files)
                this._completeAudit(data);
            }

        } catch (e) {
            console.error("Audit Failed:", e);
            status.innerText = 'FAILED';
            status.className = 'badge badge-critical';
            progress.style.display = 'none';
            btn.disabled = false;
            if (window.app.showToast) {
                window.app.showToast("Pipeline Error: " + e.message, "error");
            } else {
                alert("Audit Failed: " + e.message);
            }
        }
    },

    async startPolling(taskId) {
        const progressBar = document.getElementById('audit-progress-bar');
        const stepPct = document.getElementById('audit-step-pct');
        const status = document.getElementById('audit-status-badge');
        const progress = document.getElementById('audit-progress');
        const btn = document.getElementById('btn-start-audit');

        let attempts = 0;
        const maxAttempts = 900; // 25 minutes max (matches server llm_timeout of 600s)
        const pollInterval = 2000; // poll every 2s

        const poll = async () => {
            try {
                const response = await fetch(`/api/expert-audit/status/${taskId}`);
                const task = await response.json();

                if (task.status === 'COMPLETED') {
                    this._completeAudit(task.results);
                } else if (task.status === 'FAILED') {
                    throw new Error(task.error || "Background task failed");
                } else if (attempts < maxAttempts) {
                    attempts++;

                    // EA-H07 FIX: Use real progress from backend if available
                    if (task.progress !== undefined) {
                        progressBar.style.width = `${task.progress}%`;
                        stepPct.innerText = `${task.progress}%`;
                        if (task.step_label) {
                            document.getElementById('audit-step-label').innerText = task.step_label;
                        }
                    } else {
                        // Fallback to smooth fake progress
                        const fakeProgress = Math.min(95, 10 + (attempts * 2));
                        progressBar.style.width = `${fakeProgress}%`;
                        stepPct.innerText = `${fakeProgress}%`;
                    }

                    setTimeout(poll, pollInterval);
                } else {
                    throw new Error("Audit timed out. The large capture is taking longer than expected. Please check back in a moment.");
                }
            } catch (e) {
                console.error("Polling Error:", e);
                status.innerText = 'FAILED';
                status.className = 'badge badge-critical';
                progress.style.display = 'none';
                btn.disabled = false;
                if (window.app.showToast) window.app.showToast(e.message, "error");
            }
        };

        setTimeout(poll, pollInterval);
    },

    _completeAudit(data) {
        const btn = document.getElementById('btn-start-audit');
        const progress = document.getElementById('audit-progress');
        const status = document.getElementById('audit-status-badge');
        const progressBar = document.getElementById('audit-progress-bar');
        const stepPct = document.getElementById('audit-step-pct');

        this.lastAuditData = data;
        progressBar.style.width = "100%";
        progressBar.style.animation = "none";
        stepPct.innerText = "100%";

        setTimeout(() => {
            progress.style.display = 'none';
            this.renderAuditResults(data, false);
            status.innerText = 'COMPLETED';
            status.className = 'badge badge-success';
            btn.disabled = false;
            if (window.app.showToast) window.app.showToast("Expert Audit Completed Successfully!", "success");
        }, 800);
    },

    async exportAuditReport(format = 'pdf') {
        if (!this.lastAuditData) {
            if (window.app.showToast) window.app.showToast("No audit data to export. Run an audit first.", "warning");
            return;
        }

        try {
            const response = await fetch('/api/reports/generate', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    tool_name: 'expert_diagnostic_audit',
                    data: this.lastAuditData,
                    format: format
                })
            });

            const result = await response.json();
            if (result.status === 'success') {
                window.location.href = result.url;
                if (window.app.showToast) window.app.showToast(`Report generated: ${result.filename}`, 'success');
            } else {
                throw new Error(result.detail || "Report generation failed");
            }
        } catch (e) {
            console.error("Report Export Failed:", e);
            if (window.app.showToast) window.app.showToast("Export Error: " + e.message, "error");
        }
    },

    expandAuditFindings() {
        if (!this.lastAuditData) return;
        this.renderAuditResults(this.lastAuditData, true); // re-render with expansion
    },

    expandAuditTimeline() {
        if (!this.lastAuditData) return;
        this.renderAuditTimeline(this.lastAuditData, true);
    },

    renderAuditResults(data, expandFindings = false) {
        document.getElementById('audit-results').style.display = 'block';

        // Summary Stats
        const summary = data.summary || {};
        const database = data.database || {};

        // Quality Metrics
        const aisScore = summary.global_compliance_score || (data.pcap && data.pcap.expert_metrics ? data.pcap.expert_metrics.ais_score : 0);
        document.getElementById('audit-score').innerText = aisScore;
        document.getElementById('audit-faults').innerText = summary.critical_faults || 0;
        document.getElementById('audit-incidents').innerText = summary.log_incidents || 0;

        const dbFrames = database.summary ? database.summary.total_frames : 0;
        document.getElementById('audit-db-frames').innerText = dbFrames;

        // EA-H04 FIX: Dynamic color for audit score
        const scoreEl = document.getElementById('audit-score');
        scoreEl.style.color = aisScore > 80 ? 'var(--green)' : aisScore > 50 ? 'var(--orange)' : 'var(--error)';

        const asilBadge = document.getElementById('audit-asil-badge');
        if (summary.critical_faults > 0) {
            asilBadge.style.color = 'var(--error)';
            asilBadge.innerText = 'ASIL-D VIOLATION DETECTED';
        } else {
            asilBadge.style.color = 'var(--text-muted)';
            asilBadge.innerText = 'ISO 26262 COVERAGE';
        }

        // AI Summary Synthesis (Prioritize Expert RCA)
        const summaryBox = document.getElementById('audit-ai-summary');
        let aiText = "No expert synthesis generated. Pipeline may have bypassed AI stages.";

        if (data.expert_rca && data.expert_rca.rca_report) {
            aiText = data.expert_rca.rca_report;
        } else if (data.summary && data.summary.executive_summary) {
            aiText = data.summary.executive_summary;
        } else if (data.tests && (data.tests.summary || data.tests.insight)) {
            aiText = data.tests.summary || data.tests.insight;
        }

        // Simple MD rendering replacement or preservation
        summaryBox.innerHTML = this._renderMarkdown(aiText);

        // Findings List
        const findingsList = document.getElementById('audit-findings-list');
        findingsList.innerHTML = '';
        const pcapFindings = (data.pcap && data.pcap.findings) || [];

        // EA-M03 FIX: Truncation indicator
        const maxFindings = expandFindings ? pcapFindings.length : 10;
        const shownFindings = pcapFindings.slice(0, maxFindings);

        document.getElementById('audit-findings-count').innerText = `${shownFindings.length} of ${pcapFindings.length}`;
        const expandBtn = document.getElementById('audit-findings-expand');
        expandBtn.style.display = (!expandFindings && pcapFindings.length > 10) ? 'block' : 'none';

        if (shownFindings.length === 0) {
            findingsList.innerHTML = `<div style="padding:16px; text-align:center; color:var(--text-muted); border:1px dashed var(--border); border-radius:8px;">No protocol or safety violations found.</div>`;
        }

        shownFindings.forEach(f => {
            const div = document.createElement('div');
            div.className = 'finding-item';
            div.style.padding = '12px';
            // EA-H05 FIX: properly maps to CSS variables
            const sevLower = (f.severity || 'info').toLowerCase();
            div.style.borderLeft = `3px solid var(--severity-${sevLower})`;
            div.style.background = 'rgba(255,255,255,0.02)';
            div.style.borderRadius = '0 6px 6px 0';

            // Map severity to standard badge class (fallback to info if weird)
            let badgeClass = 'badge-info';
            if (sevLower === 'critical') badgeClass = 'badge-critical';
            else if (sevLower === 'error') badgeClass = 'badge-error';
            else if (sevLower === 'warning') badgeClass = 'badge-warning';

            div.innerHTML = `
                <div style="display:flex; justify-content:space-between; align-items:center;">
                    <span style="font-weight:600; font-size:0.85rem;">${f.protocol || 'Unknown'} Violation</span>
                    <span class="badge ${badgeClass}" style="font-size:0.6rem;">${f.severity || 'INFO'}</span>
                </div>
                <div style="font-size:0.85rem; margin-top:6px; color:var(--text-secondary); line-height:1.4;">${f.message}</div>
            `;
            findingsList.appendChild(div);
        });

        this.renderAuditTimeline(data, false);
    },

    renderAuditTimeline(data, expandTimeline = false) {
        // Timeline
        const timelineEl = document.getElementById('audit-timeline');
        timelineEl.innerHTML = '';
        const timeline = (data.pcap && data.pcap.timeline) || [];

        // EA-M04 FIX: Timeline truncation limit
        const maxEvents = expandTimeline ? timeline.length : 15;
        const shownEvents = timeline.slice(0, maxEvents);

        document.getElementById('audit-timeline-count').innerText = `${shownEvents.length} of ${timeline.length}`;
        const expandBtn = document.getElementById('audit-timeline-expand');
        expandBtn.style.display = (!expandTimeline && timeline.length > 15) ? 'block' : 'none';

        if (shownEvents.length === 0) {
            timelineEl.innerHTML = `<div style="padding:16px; text-align:center; color:var(--text-muted); border:1px dashed var(--border); border-radius:8px;">No events recorded.</div>`;
            return;
        }

        shownEvents.forEach(e => {
            const div = document.createElement('div');
            div.style.fontSize = '0.8rem';
            div.style.padding = '6px 0';
            div.style.borderBottom = '1px solid rgba(255,255,255,0.05)';
            div.style.display = 'flex';
            div.style.gap = '8px';

            // EA-H03 FIX: Safe timestamp rendering to prevent null-crash
            const safeTs = (+(e.timestamp || 0)).toFixed(3);

            div.innerHTML = `
                <div style="color:var(--text-muted); font-family:var(--font-mono); font-size:0.7rem; flex-shrink:0; width:60px;">[${safeTs}s]</div>
                <div>
                    <span style="color:var(--accent); font-weight:500;">${e.type}:</span>
                    <span style="color:var(--text-secondary);">${e.message}</span>
                </div>
            `;
            timelineEl.appendChild(div);
        });
    },

    /** Lightweight Markdown → HTML renderer */
    _renderMarkdown(md) {
        if (!md) return '';
        const lines = md.split('\n');
        let html = '', inList = false;
        for (const rawLine of lines) {
            let line = rawLine;
            if (line.startsWith('### ')) {
                if (inList) { html += '</ul>'; inList = false; }
                html += `<h3 style="color:var(--accent);margin:16px 0 6px;font-size:0.85rem;text-transform:uppercase;letter-spacing:1px;">${line.slice(4)}</h3>`;
                continue;
            }
            if (line.startsWith('## ')) {
                if (inList) { html += '</ul>'; inList = false; }
                html += `<h2 style="color:var(--accent);margin:16px 0 6px;">${line.slice(3)}</h2>`;
                continue;
            }
            if (line.match(/^[-*] /)) {
                if (!inList) { html += '<ul style="padding-left:20px;margin:8px 0;">'; inList = true; }
                html += `<li style="margin:4px 0;">${this._inlineMd(line.slice(2))}</li>`;
                continue;
            }
            if (inList) { html += '</ul>'; inList = false; }
            if (line.trim() === '') { html += '<br>'; continue; }
            html += `<p style="margin:5px 0;line-height:1.65;">${this._inlineMd(line)}</p>`;
        }
        if (inList) html += '</ul>';
        return html;
    },

    _inlineMd(text) {
        return text
            .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
            .replace(/\*(.+?)\*/g, '<em>$1</em>')
            .replace(/`(.+?)`/g, '<code style="background:rgba(34,211,238,0.1);color:var(--accent);padding:1px 5px;border-radius:3px;font-family:var(--font-mono);font-size:0.85em;">$1</code>');
    }
};
