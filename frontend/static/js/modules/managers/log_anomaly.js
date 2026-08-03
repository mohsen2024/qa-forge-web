import { ApiClient } from '../api/client.js';
import { Toast } from '../ui/toast.js';

/**
 * QA Forge Log Anomaly Manager
 */
export const LogAnomalyManager = {
    currentLogFile: null,
    currentLogData: null,

    async analyzeLogs() {
        const btn = document.getElementById('btn-log-analyze');
        if (!this.currentLogFile || !btn) return;
        const origHtml = btn.innerHTML;
        btn.innerHTML = '<span class="loading-spinner" style="width:14px; height:14px; border-width:2px;"></span> Analyzing...';
        btn.disabled = true;
        const formData = new FormData();
        formData.append("file", this.currentLogFile);
        try {
            // 1. Submit file and get task_id
            const acceptRes = await ApiClient.post('/api/log-anomaly/analyze', formData, true);
            if (acceptRes.error) { Toast.error("Error: " + acceptRes.error); return; }
            
            const taskId = acceptRes.task_id;
            if (!taskId) { Toast.error("Invalid response from server (missing task_id)."); return; }
            
            // 2. Poll the status endpoint until COMPLETED or FAILED
            while (true) {
                await new Promise(r => setTimeout(r, 1500)); // Poll every 1.5s
                const statusRes = await ApiClient.get(`/api/log-anomaly/analyze/status/${taskId}`);
                
                if (statusRes.status === "COMPLETED") {
                    const data = statusRes.result;
                    this.currentLogData = data;
                    this.renderLogResults(data);
                    Toast.success(`Scanned ${data.summary?.total_lines ?? 0} lines — ${data.summary?.total_anomalies_found ?? 0} high-risk anomaly(s) found.`);
                    break;
                } else if (statusRes.status === "FAILED") {
                    Toast.error("Analysis failed: " + (statusRes.error || "Internal error"));
                    break;
                } else if (statusRes.status === "NOT_FOUND") {
                    Toast.error("Task not found or expired on server.");
                    break;
                }
                // If RUNNING, continue the loop
            }
        } catch (e) {
            console.error('Log analysis failed', e);
            Toast.error("Failed to analyze logs: " + e.message);
        } finally {
            btn.innerHTML = origHtml;
            btn.disabled = false;
        }
    },

    renderLogResults(data) {
        const resultsEl = document.getElementById('log-results');
        if (!resultsEl) return;
        resultsEl.style.display = 'block';
        
        const summary = data.summary || {};
        document.getElementById('log-stat-lines').innerText = summary.total_lines || 0;
        document.getElementById('log-stat-anomalies').innerText = summary.total_anomalies_found || 0;
        document.getElementById('log-stat-avg-score').innerText = summary.correlated_incidents || 0;
        // Update label for entropy since we switched to incident count
        const entropyLabel = document.querySelector('#log-stat-avg-score').previousElementSibling;
        if (entropyLabel) entropyLabel.innerText = 'Correlated Incidents';

        // 1. Render Raw Anomaly List (Heatmap)
        const listEl = document.getElementById('log-anomaly-list');
        if (listEl) {
            listEl.innerHTML = '';
            const raw = data.raw_anomalies || [];
            if (raw.length === 0) {
                listEl.innerHTML = '<div style="text-align:center; padding:20px; opacity:0.5;">No high-risk lines detected.</div>';
            } else {
                raw.forEach(a => {
                    const score = a.score || 0;
                    const badgeClass = score >= 40 ? 'badge-critical' : score >= 25 ? 'badge-warning' : 'badge-info';
                    const label = score >= 40 ? 'CRITICAL' : score >= 25 ? 'WARNING' : 'INFO';
                    
                    const row = document.createElement('div');
                    row.className = 'finding-card';
                    row.style.padding = '10px 16px';
                    row.style.borderLeft = `4px solid ${this.getScoreColor(score)}`;
                    row.innerHTML = `
                        <div style="display:flex; align-items:center; gap:12px;">
                            <span class="badge ${badgeClass}" style="min-width:70px; text-align:center;">${label}</span>
                            <span style="font-family:var(--font-mono); font-size:0.75rem; opacity:0.6;">Line ${a.line_num}</span>
                            <code style="flex:1; font-size:0.85rem; color:var(--text-primary); white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">${a.text.split('\n')[0]}</code>
                            <span style="font-weight:bold; color:var(--accent); font-size:0.8rem;">${score}</span>
                        </div>`;
                    listEl.appendChild(row);
                });
            }
        }

        // 2. Render Clustered Incidents (with AI RCA)
        const incidentList = document.getElementById('log-incident-list');
        if (incidentList) {
            incidentList.innerHTML = '';
            const incidents = data.incidents || [];
            incidents.forEach(inc => {
                const card = document.createElement('div');
                card.className = 'card';
                card.style.background = 'rgba(255,255,255,0.02)';
                card.style.border = '1px solid var(--border)';
                
                let findingsHtml = inc.findings.map(f => `
                    <div style="margin-top:8px; padding-left:12px; border-left:1px solid rgba(255,255,255,0.1);">
                        <div style="font-size:0.75rem; color:var(--text-muted);">${f.timestamp || 'No Timestamp'} | ${f.ecu}</div>
                        <div style="font-family:var(--font-mono); font-size:0.8rem; color:var(--text-primary);">${f.text}</div>
                    </div>
                `).join('');

                // Parse ai_root_cause: strip ```json fences that LLMs often return
                const _rca = this._parseAiRootCause(inc.ai_root_cause || '');
                const rcaText = _rca.root_cause;
                const filterHint = _rca.pcap_filter_suggestion || inc.pcap_filter_suggestion;

                card.innerHTML = `
                    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:16px;">
                        <h4 style="margin:0; color:var(--accent);">${inc.id}</h4>
                        <div class="badge badge-critical">Risk Score: ${Math.round(inc.risk_score)}</div>
                    </div>
                    <div style="margin-bottom:16px;">
                        <div style="font-size:0.7rem; color:var(--text-muted); text-transform:uppercase;">Identified Anomalies</div>
                        ${findingsHtml}
                    </div>
                    ${rcaText ? `
                        <div style="padding:16px; background:rgba(34,211,238,0.05); border-radius:8px; border:1px solid rgba(34,211,238,0.1);">
                            <div style="display:flex; align-items:center; gap:8px; margin-bottom:8px;">
                                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="2"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg>
                                <strong style="font-size:0.8rem; color:var(--accent);">AI Root Cause Analysis</strong>
                            </div>
                            <p style="font-size:0.9rem; margin:0; line-height:1.5;">${rcaText}</p>
                            ${filterHint ? `
                                <div style="margin-top:12px; padding-top:12px; border-top:1px solid rgba(255,255,255,0.1);">
                                    <div style="font-size:0.7rem; color:var(--text-muted); text-transform:uppercase; margin-bottom:4px;">PCAP Investigation Filter</div>
                                    <code style="background:#000; color:#10B981; padding:4px 8px; border-radius:4px; font-size:0.8rem; display:block;">${filterHint}</code>
                                </div>
                            ` : ''}
                        </div>
                    ` : ''}
                `;
                incidentList.appendChild(card);
            });
        }

        // 3. Render Executive Summary
        const insightEl = document.getElementById('log-ai-insight');
        if (insightEl) {
            const summary = data.ai_executive_summary || data.ai_expert_insight;
            if (summary) {
                insightEl.parentElement.style.display = 'block';
                insightEl.innerHTML = this._renderMarkdown(summary);
            } else {
                insightEl.parentElement.style.display = 'none';
            }
        }
    },

    getScoreColor(score) {
        if (score >= 40) return 'var(--error)';
        if (score >= 25) return 'var(--warning)';
        return 'var(--accent)';
    },

    /** Lightweight Markdown → HTML renderer (shared pattern with pcap.js) */
    _renderMarkdown(md) {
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
    },

    /**
     * Parse ai_root_cause strings from LLM responses.
     * LLMs often return a ```json { "root_cause": "...", "pcap_filter_suggestion": "..." } ```
     * code block instead of plain text. This strips the fence and extracts the fields.
     * Returns { root_cause: string, pcap_filter_suggestion: string|null }.
     */
    _parseAiRootCause(raw) {
        if (!raw || !raw.trim()) return { root_cause: '', pcap_filter_suggestion: null };
        const stripped = raw.trim();
        // Match ```json ... ``` or ``` ... ``` fences (greedy on the JSON object)
        const fenceMatch = stripped.match(/```(?:json)?\s*(\{[\s\S]*?\})\s*```/);
        let jsonStr = null;
        if (fenceMatch) {
            jsonStr = fenceMatch[1];
        } else if (stripped.startsWith('{') && stripped.endsWith('}')) {
            jsonStr = stripped;
        }
        if (jsonStr) {
            try {
                const parsed = JSON.parse(jsonStr);
                return {
                    root_cause: parsed.root_cause || stripped,
                    pcap_filter_suggestion: parsed.pcap_filter_suggestion || parsed.pcap_filter || null
                };
            } catch (_) { /* fall through to plain text */ }
        }
        // If there's a JSON block embedded in prose, extract root_cause from it
        const embeddedMatch = stripped.match(/"root_cause"\s*:\s*"([^"]+)"/);
        if (embeddedMatch) {
            const filterMatch = stripped.match(/"pcap_filter_suggestion"\s*:\s*"([^"]+)"/);
            return {
                root_cause: embeddedMatch[1],
                pcap_filter_suggestion: filterMatch ? filterMatch[1] : null
            };
        }
        // Plain prose — strip any leftover code fences
        return {
            root_cause: stripped.replace(/```(?:json)?/g, '').replace(/```/g, '').trim(),
            pcap_filter_suggestion: null
        };
    },

    async exportLogReport(format) {
        if (!this.currentLogData) return;
        try {
            const res = await ApiClient.post('/api/reports/generate', { tool_name: "Log Anomaly Detector", data: this.currentLogData, format });
            if (res.url) window.open(res.url, '_blank');
            else Toast.error('Report generation failed.');
        } catch (e) { Toast.error("Failed to generate report: " + e.message); }
    }
};
