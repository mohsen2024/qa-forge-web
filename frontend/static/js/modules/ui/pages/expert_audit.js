export function renderExpertAudit() {
        return `
            <div style="margin-bottom: 24px; display: flex; justify-content: space-between; align-items: flex-end;">
                <div>
                    <h1>Expert Diagnostic Audit</h1>
                    <p>Automated end-to-end orchestration: ARXML &plus; DBC &plus; PCAP &plus; Log &plus; AI Expert.</p>
                </div>
                <div style="display: flex; align-items: center; gap: 8px;">
                    <div class="button-group" style="width: auto; margin-right: 16px;">
                        <button class="btn btn-secondary btn-xs" onclick="app.exportAuditReport('pdf')" style="border-color: var(--primary); color: var(--primary);">Export PDF</button>
                        <button class="btn btn-secondary btn-xs" onclick="app.exportAuditReport('html')" style="border-color: var(--accent); color: var(--accent);">Export HTML</button>
                    </div>
                    <div id="audit-status-badge" class="badge badge-info" style="padding: 4px 12px; font-size: 0.8rem; border-radius: 20px;">READY</div>
                </div>
            </div>

            <div class="card" style="margin-bottom: 32px; border: 1px solid var(--accent); background: linear-gradient(135deg, rgba(34,211,238,0.05) 0%, transparent 100%);">
                <!-- EA-M01 FIX: 4-column grid; ARXML drop zone is now column 2 -->
                <div style="display: grid; grid-template-columns: 1fr 1fr 1fr 1fr; gap: 20px; padding: 24px;">
                    <div class="audit-dropzone" id="audit-pcap-drop" onclick="document.getElementById('audit-pcap-file').click()">
                        <div style="font-size: 0.7rem; color: var(--text-muted); text-transform: uppercase; margin-bottom: 8px;">1. Network Capture *</div>
                        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>
                        <div id="audit-pcap-name" style="font-size: 0.85rem; font-weight: 600; color: var(--accent); margin-top: 4px;">Attach .pcap/.pcapng</div>
                        <input type="file" id="audit-pcap-file" style="display:none" onchange="app.handleExpertPcapUpload(event)">
                    </div>
                    <div class="audit-dropzone" id="audit-arxml-drop" onclick="document.getElementById('audit-arxml-file').click()">
                        <div style="font-size: 0.7rem; color: var(--text-muted); text-transform: uppercase; margin-bottom: 8px;">2. Diagnostic Database (Optional)</div>
                        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="var(--proto-someip)" stroke-width="2"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>
                        <div id="audit-arxml-name" style="font-size: 0.85rem; color: var(--text-muted); margin-top: 4px;">Attach .arxml or .dbc</div>
                        <input type="file" id="audit-arxml-file" style="display:none" accept=".arxml,.xml,.dbc" onchange="app.handleExpertArxmlUpload(event)">
                    </div>
                    <div class="audit-dropzone" id="audit-log-drop" onclick="document.getElementById('audit-log-file').click()">
                        <div style="font-size: 0.7rem; color: var(--text-muted); text-transform: uppercase; margin-bottom: 8px;">3. ECU Logs (Optional)</div>
                        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="var(--proto-can)" stroke-width="2"><path d="M2 12h4l2-9 5 18 3-9h6"/></svg>
                        <div id="audit-log-name" style="font-size: 0.85rem; color: var(--text-muted); margin-top: 4px;">Attach .log/.txt</div>
                        <input type="file" id="audit-log-file" style="display:none" onchange="app.handleExpertLogUpload(event)">
                    </div>
                    <div style="border-left: 1px solid var(--border); padding-left: 20px; display: flex; flex-direction: column; justify-content: center;">
                        <label style="font-size: 0.7rem; color: var(--text-muted); text-transform: uppercase;">4. Audit Requirements</label>
                        <textarea id="audit-reqs" class="input dark-input" style="height: 68px; margin-top: 8px; font-size: 0.8rem; resize: none;" placeholder="e.g. ISO 26262 ASIL-D Security Audit"></textarea>
                    </div>
                </div>
                <div style="padding: 16px 24px; background: rgba(255,255,255,0.02); border-top: 1px solid var(--border); text-align: right;">
                    <button class="btn btn-primary" id="btn-start-audit" onclick="app.runExpertAudit()" style="padding: 10px 32px;">Start Integrated Audit</button>
                </div>
            </div>

            <div id="audit-progress" style="display: none; margin-bottom: 32px;">
                <div style="display: flex; justify-content: space-between; margin-bottom: 8px;">
                    <span id="audit-step-label" style="font-size: 0.9rem; color: var(--accent);">Orchestrating Pipeline...</span>
                    <span id="audit-step-pct" style="font-size: 0.9rem; font-family: var(--font-mono);">0%</span>
                </div>
                <div style="height: 4px; background: var(--border); border-radius: 2px; overflow: hidden;">
                    <div id="audit-progress-bar" style="height: 100%; width: 0%; background: var(--accent); transition: width 0.4s ease;"></div>
                </div>
            </div>

            <div id="audit-results" style="display: none;">
                <div class="grid" style="margin-bottom: 32px; grid-template-columns: repeat(4, 1fr);">
                    <div class="card" style="text-align: center; border-bottom: 3px solid var(--accent); padding: 16px;">
                        <div style="font-size: 0.7rem; color: var(--text-muted);">AIS Score</div>
                        <div id="audit-score" style="font-size: 1.5rem; font-weight: 800; color: var(--accent);">--</div>
                        <div id="audit-asil-badge" style="font-size: 0.6rem; color: var(--text-muted); font-weight: bold; margin-top: 4px;">ISO 26262 COMPLIANCE</div>
                    </div>
                    <div class="card" style="text-align: center; border-bottom: 3px solid var(--error); padding: 16px;">
                        <div style="font-size: 0.7rem; color: var(--text-muted);">Critical Faults</div>
                        <div id="audit-faults" style="font-size: 1.5rem; font-weight: 800; color: var(--error);">--</div>
                        <div style="font-size: 0.6rem; color: var(--text-muted); margin-top: 4px;">ASIL-D POTENTIAL</div>
                    </div>
                    <div class="card" style="text-align: center; border-bottom: 3px solid var(--primary); padding: 16px;">
                        <div style="font-size: 0.7rem; color: var(--text-muted);">Log Incidents</div>
                        <div id="audit-incidents" style="font-size: 1.5rem; font-weight: 800; color: var(--primary);">--</div>
                        <div style="font-size: 0.6rem; color: var(--text-muted); margin-top: 4px;">RISK ESCALATIONS</div>
                    </div>
                    <div class="card" style="text-align: center; border-bottom: 3px solid #10B981; padding: 16px;">
                        <div style="font-size: 0.7rem; color: var(--text-muted);">Database Context</div>
                        <div id="audit-db-frames" style="font-size: 1.5rem; font-weight: 800; color: #10B981;">--</div>
                        <div id="audit-db-status" style="font-size: 0.6rem; color: var(--text-muted); margin-top: 4px;">SIGNALS DECODED</div>
                    </div>
                </div>

                <div class="card" style="border: 1px solid rgba(167, 139, 250, 0.2); background: rgba(167, 139, 250, 0.02); margin-bottom: 32px;">
                    <div style="display: flex; align-items: center; gap: 12px; margin-bottom: 16px;">
                        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#A78BFA" stroke-width="2"><path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5"/></svg>
                        <h3 style="color: #A78BFA;">AI Executive Summary</h3>
                    </div>
                    <div id="audit-ai-summary" style="font-size: 0.95rem; line-height: 1.6; color: var(--text-primary);"></div>
                </div>

                <div class="grid" style="grid-template-columns: 1fr 1fr;">
                    <div class="card">
                        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:16px;">
                            <h3 style="margin:0;">Compliance Findings</h3>
                            <span id="audit-findings-count" style="font-size:0.75rem; color:var(--text-muted);"></span>
                        </div>
                        <div id="audit-findings-list" style="display: flex; flex-direction: column; gap: 12px;"></div>
                        <button id="audit-findings-expand" style="display:none; margin-top:12px; width:100%;" class="btn btn-secondary" onclick="app.expandAuditFindings()">Show all findings</button>
                    </div>
                    <div class="card">
                        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:16px;">
                            <h3 style="margin:0;">System Timeline</h3>
                            <span id="audit-timeline-count" style="font-size:0.75rem; color:var(--text-muted);"></span>
                        </div>
                        <div id="audit-timeline" style="display: flex; flex-direction: column; gap: 8px;"></div>
                        <button id="audit-timeline-expand" style="display:none; margin-top:12px; width:100%;" class="btn btn-secondary" onclick="app.expandAuditTimeline()">Show all events</button>
                    </div>
                </div>
            </div>
        `;
    }
