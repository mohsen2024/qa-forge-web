export function renderDashboard(healthData = {}) {
        const lastAis = parseInt(localStorage.getItem('qa_forge_last_ais') ?? '100', 10);
        const aisColor = lastAis > 80 ? '#10B981' : lastAis > 50 ? '#F59E0B' : '#EF4444';
        const r = 22, circ = 2 * Math.PI * r;
        const offset = circ - (lastAis / 100) * circ;
        return `
            <div style="margin-bottom:32px; display:flex; justify-content:space-between; align-items:flex-start; animation: modal-in 0.6s ease-out;">
                <div>
                    <h1 style="margin-bottom:4px; font-size:2.2rem; background: linear-gradient(135deg, #ffffff 0%, var(--text-secondary) 100%); -webkit-background-clip: text; -webkit-text-fill-color: transparent;">QA Forge Dashboard</h1>
                    <p style="margin:0; font-size:1.05rem; color:var(--text-secondary);">Automotive Network Intelligence &amp; ISO 26262 QA Suite</p>
                </div>
                <div class="ais-ring-wrap" style="flex-direction:column; align-items:center; gap:4px;">
                    <svg class="ais-ring-svg" width="60" height="60" viewBox="0 0 60 60">
                        <circle class="ais-ring-track" cx="30" cy="30" r="${r}"/>
                        <circle class="ais-ring-fill" cx="30" cy="30" r="${r}"
                            style="stroke:${aisColor}; stroke-dasharray:${circ}; stroke-dashoffset:${offset};"/>
                    </svg>
                    <span id="ais-ring-label" style="font-size:1.2rem;font-weight:800;color:${aisColor};margin-top:-46px;display:block;text-align:center;position:relative;z-index:1;">${lastAis}</span>
                    <span style="font-size:0.65rem;color:var(--text-muted);letter-spacing:1px;margin-top:32px;">AIS SCORE</span>
                </div>
            </div>

            <div class="card card-glass" style="margin-bottom:32px; border-left:4px solid var(--accent); position: relative;">
                <div style="position: absolute; top: -50px; left: -50px; width: 150px; height: 150px; background: var(--accent); filter: blur(80px); opacity: 0.15; border-radius: 50%;"></div>
                <div class="card-header">
                    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                    <h3 style="color:var(--accent);">System Integrity — Last Audit</h3>
                </div>
                <div style="display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:20px; padding:8px 0;">
                    <div style="border-right:1px solid var(--border); padding-right:16px;">
                        <span style="font-size:0.7rem;color:var(--text-muted);text-transform:uppercase;letter-spacing:1px;">Network Health</span>
                        <p style="margin:8px 0 0; font-size:0.85rem; line-height:1.5;">Deep-scans Ethernet for <strong>DoIP/UDS sequences</strong> and <strong>SOME/IP-SD lifecycle</strong> violations.</p>
                    </div>
                    <div style="border-right:1px solid var(--border); padding-right:16px;">
                        <span style="font-size:0.7rem;color:var(--text-muted);text-transform:uppercase;letter-spacing:1px;">Security Protocols</span>
                        <p style="margin:8px 0 0; font-size:0.85rem; line-height:1.5;">Active audits for <strong>MACsec / IPsec / SecOC</strong> integrity, IKEv2 key negotiation, and PTP jitter.</p>
                    </div>
                    <div>
                        <span style="font-size:0.7rem;color:var(--text-muted);text-transform:uppercase;letter-spacing:1px;">ISO 26262 Compliance</span>
                        <p style="margin:8px 0 0; font-size:0.85rem; line-height:1.5;">Findings tagged with <strong>ASIL impact</strong> for functional safety traceability and audit trails.</p>
                    </div>
                </div>
            </div>

            <!-- Health Status Bar (Dynamic) -->
            <div style="margin-bottom: 32px; display: flex; gap: 16px; background: rgba(34, 211, 238, 0.05); padding: 16px; border-radius: 8px; border: 1px solid var(--border);">
                <div style="flex: 1;">
                    <div style="font-size: 0.7rem; color: var(--text-muted); text-transform: uppercase;">LLM Engine</div>
                    <div style="font-weight: 600; color: var(--accent);">${healthData.llm_provider || 'Loading...'}</div>
                </div>
                <div style="flex: 1;">
                    <div style="font-size: 0.7rem; color: var(--text-muted); text-transform: uppercase;">Recent Jobs</div>
                    <div style="font-weight: 600;">${healthData.recent_jobs !== undefined ? healthData.recent_jobs : '-'}</div>
                </div>
                <div style="flex: 1;">
                    <div style="font-size: 0.7rem; color: var(--text-muted); text-transform: uppercase;">Upload Storage</div>
                    <div style="font-weight: 600;">${healthData.upload_size_mb !== undefined ? healthData.upload_size_mb + ' MB' : '-'}</div>
                </div>
            </div>

            <div class="grid">
                <div class="card card-clickable" onclick="app.navigate('pcap')" style="cursor:pointer; border-bottom:3px solid var(--proto-doip);">
                    <div class="card-header">
                        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="var(--proto-doip)" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>
                        <h3>PCAP Expert Analyzer</h3>
                    </div>
                    <p style="font-size:0.88rem;">L2–L7 deep-packet inspection for CAN, SOME/IP, DoIP, MACsec, and PTP. AI-driven Root Cause Analysis with streaming output.</p>
                    <div style="display:flex; gap:6px; flex-wrap:wrap; margin-top:8px;">
                        <span class="badge badge-info">DoIP</span><span class="badge badge-info">SOME/IP</span><span class="badge badge-warning">CAN</span><span class="badge badge-critical">IPsec</span>
                    </div>
                </div>

                <div class="card card-clickable" onclick="app.navigate('log-anomaly')" style="cursor:pointer; border-bottom:3px solid var(--error);">
                    <div class="card-header">
                        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="var(--error)" stroke-width="2"><path d="M2 12h4l2-9 5 18 3-9h6"/></svg>
                        <h3>Log Anomaly Engine</h3>
                    </div>
                    <p style="font-size:0.88rem;">Entropy-based risk scoring across ECU traces. AI expert synthesizes root-cause hypotheses from the highest-risk log lines.</p>
                    <div style="display:flex; gap:6px; flex-wrap:wrap; margin-top:8px;">
                        <span class="badge badge-critical">Entropy</span><span class="badge badge-warning">AI Insight</span>
                    </div>
                </div>

                <div class="card card-clickable" onclick="app.navigate('arxml')" style="cursor:pointer; border-bottom:3px solid #F472B6;">
                    <div class="card-header">
                        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#F472B6" stroke-width="2"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>
                        <h3>ARXML &amp; FIBEX Explorer</h3>
                    </div>
                    <p style="font-size:0.88rem;">Parse AUTOSAR system descriptions, cross-reference CAN IDs and SOME/IP service IDs with live network traffic.</p>
                    <div style="display:flex; gap:6px; flex-wrap:wrap; margin-top:8px;">
                        <span class="badge badge-success">AUTOSAR</span><span class="badge badge-info">Signal Map</span>
                    </div>
                </div>
            </div>
        `;
    }
