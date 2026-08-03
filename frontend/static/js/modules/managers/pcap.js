import { ApiClient } from '../api/client.js';
import { Toast } from '../ui/toast.js';

/**
 * QA Forge PCAP Manager
 */
export const PcapManager = {
    currentPcapFile: null,
    currentArxmlFile: null,
    currentPcapData: null,

    async analyzePcap() {
        const btn = document.getElementById('btn-pcap-analyze');
        if (!this.currentPcapFile || !btn) return;
        const orig = btn.innerHTML;
        btn.innerHTML = '<span class="loading-spinner" style="width:14px;height:14px;border-width:2px;"></span> Analyzing...';
        btn.disabled = true;
        const formData = new FormData();
        formData.append('file', this.currentPcapFile);
        if (this.currentArxmlFile) formData.append('arxml_file', this.currentArxmlFile);
        try {
            const data = await ApiClient.post('/api/pcap/analyze', formData, true);
            if (data.error) { Toast.error('Analysis Error: ' + data.error); return; }
            this.currentPcapData = data;
            this.renderPcapResults(data);
            Toast.success(`Parsed ${data.summary?.total_packets_parsed ?? 0} packets — ${data.findings?.length ?? 0} finding(s) detected.`);
        } catch (e) {
            console.error('PCAP analysis failed', e);
            Toast.error('Analysis failed: ' + e.message);
        } finally {
            btn.innerHTML = orig;
            btn.disabled = false;
        }
    },

    renderPcapResults(data) {
        const resultsEl = document.getElementById('pcap-results');
        if (resultsEl) resultsEl.style.display = 'block';

        // Render packets table
        const tbody = document.getElementById('pcap-packets-tbody');
        if (tbody && data.packets) {
            tbody.innerHTML = '';
            data.packets.slice(0, 500).forEach(pkt => {
                const tr = document.createElement('tr');
                tr.setAttribute('data-id', pkt.id);
                const protoClass = this._protoClass(pkt.protocol);
                tr.className = protoClass;
                tr.style.cssText = 'border-bottom:1px solid var(--border); cursor:pointer;';
                // FIX: show full timestamp, not only milliseconds
                const timeStr = pkt.time.toFixed(4);
                tr.innerHTML = `
                    <td style="padding:6px 12px; font-family:var(--font-mono); font-size:0.8rem;">${pkt.id}</td>
                    <td style="padding:6px 12px; font-family:var(--font-mono); font-size:0.8rem;">${timeStr}</td>
                    <td style="padding:6px 12px; font-size:0.8rem;">${pkt.src_ip || pkt.src_mac || '-'}</td>
                    <td style="padding:6px 12px; font-size:0.8rem;">${pkt.dst_ip || pkt.dst_mac || '-'}</td>
                    <td style="padding:6px 12px;"><span style="background:rgba(34,211,238,0.1); color:var(--accent); padding:2px 8px; border-radius:4px; font-size:0.75rem; font-weight:600;">${pkt.protocol}</span></td>
                    <td style="padding:6px 12px; font-size:0.8rem;">${pkt.length}</td>
                    <td style="padding:6px 12px; font-size:0.8rem; opacity:0.7; max-width:300px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${pkt.info}</td>`;
                tr.addEventListener('click', () => this.showPacketInspector(pkt, tr));
                tbody.appendChild(tr);
            });
        }

        // Render conversations
        const convsTbody = document.getElementById('pcap-convs-tbody');
        if (convsTbody && data.conversations) {
            convsTbody.innerHTML = '';
            data.conversations.forEach(c => {
                const parts = c.interaction.split(' <-> ');
                const tr = document.createElement('tr');
                tr.style.borderBottom = '1px solid var(--border)';
                tr.innerHTML = `<td style="padding:10px 12px;">${parts[0] || '-'}</td><td style="padding:10px 12px;">${parts[1] || '-'}</td><td style="padding:10px 12px; font-family:var(--font-mono);">${c.count}</td><td style="padding:10px 12px; font-family:var(--font-mono);">${c.bytes}</td>`;
                convsTbody.appendChild(tr);
            });
        }

        // Render expert findings
        const findings = data.findings || [];
        const badge = document.getElementById('pcap-badge-expert');
        if (badge) { badge.innerText = findings.length; badge.style.display = findings.length ? 'inline-flex' : 'none'; }

        // Update AIS score ring if present
        const ais = data.expert_metrics?.ais_score ?? 100;
        this._updateAisRing(ais);
        localStorage.setItem('qa_forge_last_ais', ais);

        let asilCounts = { 'D': 0, 'B': 0, 'A': 0, 'QM': 0 };
        const expertList = document.getElementById('pcap-expert-list');
        if (expertList) {
            expertList.innerHTML = '';
            const realFindings = findings.filter(f => f.protocol !== 'SYSTEM');
            if (realFindings.length === 0) {
                expertList.innerHTML = '<div style="text-align:center;padding:40px;opacity:0.5;">No protocol violations found.</div>';
            } else {
                realFindings.forEach(f => {
                    const asil = f.asil_impact || 'QM';
                    let asilColor;
                    if (asil.includes('D')) { asilColor = '#EF4444'; asilCounts['D']++; }
                    else if (asil.includes('B')) { asilColor = '#F59E0B'; asilCounts['B']++; }
                    else if (asil.includes('A')) { asilColor = '#FBBF24'; asilCounts['A']++; }
                    else { asilColor = '#6B7280'; asilCounts['QM']++; }
                    const asilChip = `<span style="font-size:0.7rem;font-weight:700;padding:2px 8px;border-radius:4px;background:${asilColor}22;color:${asilColor}">${asil}</span>`;

                    const colors = { CRITICAL: 'var(--error)', WARNING: 'var(--warning)', INFO: 'var(--accent)' };
                    const card = document.createElement('div');
                    card.className = 'finding-card';
                    card.style.borderLeft = `4px solid ${colors[f.severity] || 'var(--border)'}`;
                    card.style.cursor = 'pointer';
                    card.addEventListener('click', () => {
                        const pkt = data.packets.find(p => p.id === f.packet_id);
                        const tr = document.querySelector(`#pcap-packets-tbody tr[data-id="${f.packet_id}"]`);

                        // Switch to packets tab first so user sees the result
                        if (window.app && window.app.switchPcapTab) {
                            window.app.switchPcapTab('packets');
                        } else {
                            console.warn('window.app.switchPcapTab not available');
                        }

                        if (pkt) {
                            if (tr) {
                                setTimeout(() => {
                                    tr.scrollIntoView({ behavior: 'smooth', block: 'center' });
                                    this.showPacketInspector(pkt, tr, f);
                                }, 50);
                            } else {
                                this.showPacketInspector(pkt, null, f);
                            }
                        } else {
                            Toast.warning(`Packet #${f.packet_id} exceeds the rendering limit.`);
                        }
                    });
                    card.innerHTML = `
                        <div style="display:flex;align-items:center;gap:12px;margin-bottom:8px;">
                            <span style="font-size:0.7rem;font-weight:700;padding:2px 8px;border-radius:4px;background:${colors[f.severity]}22;color:${colors[f.severity]}">${f.severity}</span>
                            ${asilChip}
                            <span style="font-family:var(--font-mono);font-size:0.75rem;opacity:0.5;">#${f.packet_id} | ${f.protocol}</span>
                            ${f.ecu ? `<span style="font-size:0.7rem;background:rgba(244,114,182,0.1);color:#F472B6;padding:2px 6px;border-radius:4px;">${f.ecu}</span>` : ''}
                        </div>
                        <div style="font-weight:600;margin-bottom:4px;">${f.message}</div>
                        <div style="font-size:0.85rem;opacity:0.65;line-height:1.5;margin-bottom:12px;">${f.root_cause || ''}</div>
                        <button style="pointer-events: none; background: rgba(34,211,238,0.1); border: 1px solid var(--accent); color: var(--accent); padding: 5px 14px; border-radius: 4px; font-size: 0.75rem; font-weight: 600; margin-top: auto; display: inline-flex; align-items: center; gap: 6px;">
                            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M5 12h14M12 5l7 7-7 7"/></svg> Jump to Packet
                        </button>`;
                    expertList.appendChild(card);
                });
            }
        }

        // Update ASIL legend counts
        if (document.getElementById('asil-d-count')) document.getElementById('asil-d-count').innerText = asilCounts['D'];
        if (document.getElementById('asil-b-count')) document.getElementById('asil-b-count').innerText = asilCounts['B'];
        if (document.getElementById('asil-a-count')) document.getElementById('asil-a-count').innerText = asilCounts['A'];
        if (document.getElementById('asil-qm-count')) document.getElementById('asil-qm-count').innerText = asilCounts['QM'];

        this._renderTopologyMap(data);
    },

    showPacketInspector(pkt, row, finding = null) {
        document.querySelectorAll('#pcap-packets-tbody tr').forEach(r => r.classList.remove('selected'));
        if (row) row.classList.add('selected');
        const inspector = document.getElementById('pcap-inspector');
        if (inspector) inspector.style.display = 'flex';

        const rangeEl = document.getElementById('pcap-inspector-range');
        if (rangeEl) rangeEl.innerText = '';

        let errorOffset = -1;
        let errorLength = -1;
        const errorProtocol = finding?.protocol || null;

        // Priority 1: Use deliberate offsets from the finding metadata
        if (finding && finding.offset !== undefined && finding.offset >= 0) {
            errorOffset = finding.offset;
            errorLength = finding.length !== undefined ? finding.length : 1;  // highlight at least one byte
            if (rangeEl && errorLength > 0) {
                rangeEl.innerText = `[Bytes 0x${errorOffset.toString(16).toUpperCase()}-0x${(errorOffset + errorLength - 1).toString(16).toUpperCase()}]`;
            } else if (rangeEl) {
                rangeEl.innerText = `[Offset 0x${errorOffset.toString(16).toUpperCase()}]`;
            }
        }

        const fieldsEl = document.getElementById('pcap-inspector-fields');
        if (fieldsEl && pkt.fields) {
            let fieldsHtml = '';
            for (const [layer, fields] of Object.entries(pkt.fields)) {
                let isError = false;
                if (errorProtocol && errorOffset === -1) {
                    const ep = errorProtocol.toUpperCase();
                    const ln = layer.toUpperCase();
                    if (ln.includes(ep) || ep.includes(ln) || (ep === 'ETH' && ln === 'ETHER') || (ep === 'IPSEC' && ['ESP', 'AH', 'ISAKMP'].includes(ln))) {
                        isError = true;
                        if (fields._offset !== undefined) {
                            errorOffset = parseInt(fields._offset);
                            errorLength = parseInt(fields._length) || 1;
                            if (rangeEl) rangeEl.innerText = `[Layer: ${layer}]`;
                        }
                    }
                }
                const borderStyle = isError ? 'border: 1px solid var(--error); padding: 8px; border-radius: 4px; background: rgba(239, 68, 68, 0.1);' : '';
                fieldsHtml += `<div style="margin-bottom:12px; ${borderStyle}"><div style="font-size:0.7rem;font-weight:700;color:${isError ? 'var(--error)' : 'var(--accent)'};text-transform:uppercase;margin-bottom:6px;">${layer}</div>`;
                for (const [k, v] of Object.entries(fields)) {
                    if (k === '_offset' || k === '_length') continue;
                    fieldsHtml += `<div class="field-row"><span class="field-key">${k}</span><span class="field-val">${v}</span></div>`;
                }
                fieldsHtml += '</div>';
            }
            fieldsEl.innerHTML = fieldsHtml;
        }

        const hexEl = document.getElementById('pcap-inspector-hex');
        if (hexEl && pkt.raw_hex) {
            const hex = pkt.raw_hex;
            let html = '';
            for (let i = 0; i < hex.length; i += 32) {
                const chunk = hex.slice(i, i + 32);
                const offset_str = (i / 2).toString(16).padStart(4, '0');

                let bytesHtml = '';
                let asciiHtml = '';
                for (let j = 0; j < chunk.length; j += 2) {
                    const byteHex = chunk.substr(j, 2);
                    const byteIndex = (i + j) / 2;
                    let isHighlighted = false;
                    if (errorOffset >= 0 && errorLength > 0 && byteIndex >= errorOffset && byteIndex < (errorOffset + errorLength)) {
                        isHighlighted = true;
                    }
                    const hlStyle = isHighlighted ? 'background-color: var(--error); color: white; padding: 0 1px; border-radius: 2px;' : '';
                    bytesHtml += `<span style="${hlStyle}">${byteHex}</span> `;

                    const cCode = parseInt(byteHex, 16);
                    const char = (cCode >= 32 && cCode < 127) ? String.fromCharCode(cCode) : '.';
                    asciiHtml += `<span style="${hlStyle}">${char}</span>`;
                }

                html += `<div class="hex-row"><span class="hex-offset">${offset_str}</span><span class="hex-bytes">${bytesHtml}</span><span class="hex-ascii">${asciiHtml}</span></div>`;
            }
            hexEl.innerHTML = html;

            if (errorOffset >= 0) {
                setTimeout(() => {
                    const firstHl = hexEl.querySelector('span[style*="var(--error)"]');
                    if (firstHl) {
                        firstHl.scrollIntoView({ behavior: 'smooth', block: 'center' });
                    }
                }, 100);
            }
        }
    },

    async runAiRcaReport() {
        const empty = document.getElementById('pcap-rca-empty');
        const loading = document.getElementById('pcap-rca-loading');
        const content = document.getElementById('pcap-rca-content');
        if (!this.currentPcapData) { alert('Please analyze a PCAP first.'); return; }
        if (empty) empty.style.display = 'none';
        if (loading) loading.style.display = 'block';
        if (content) { content.style.display = 'none'; content.innerHTML = ''; }

        // Extract up to 15 affected packets to give LLM direct visibility
        const packetsToSend = [];
        const seenPktIds = new Set();
        for (const f of this.currentPcapData.findings) {
            if (!seenPktIds.has(f.packet_id)) {
                seenPktIds.add(f.packet_id);
                const pkt = this.currentPcapData.packets.find(p => p.id === f.packet_id);
                if (pkt) {
                    packetsToSend.push({
                        id: pkt.id, time: pkt.time, src_ip: pkt.src_ip, dst_ip: pkt.dst_ip,
                        src_mac: pkt.src_mac, dst_mac: pkt.dst_mac,
                        protocol: pkt.protocol, info: pkt.info, fields: pkt.fields
                    });
                    if (packetsToSend.length >= 15) break;
                }
            }
        }

        try {
            const body = JSON.stringify({
                findings: this.currentPcapData.findings,
                summary: this.currentPcapData.summary,
                packets: packetsToSend
            });

            const response = await fetch('/api/pcap/ai-audit-stream', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body
            });

            if (!response.ok) throw new Error(`HTTP ${response.status}`);
            if (loading) loading.style.display = 'none';
            if (content) content.style.display = 'block';

            const reader = response.body.getReader();
            const decoder = new TextDecoder();
            let rawMarkdown = '';
            let buffer = '';   // buffer for incomplete lines

            while (true) {
                const { value, done } = await reader.read();
                if (done) break;

                const text = decoder.decode(value, { stream: true });
                buffer += text;
                const lines = buffer.split('\n');
                // Keep the last (possibly incomplete) line in buffer
                buffer = lines.pop() || '';

                for (const line of lines) {
                    if (!line.startsWith('data:')) continue;
                    try {
                        const chunk = JSON.parse(line.slice(5).trim());
                        if (chunk.error) {
                            if (content) content.innerHTML = `<span style="color:var(--error)">${chunk.error}</span>`;
                            Toast.error('RCA generation failed.');
                            break;
                        }
                        rawMarkdown += chunk.token || '';
                        if (content) {
                            content.classList.toggle('typing-cursor', !chunk.done);
                            content.innerHTML = this._renderMarkdown(rawMarkdown);
                        }
                        if (chunk.done) {
                            this.currentPcapData.ai_expert_insight = rawMarkdown;
                            Toast.success('AI Root Cause Analysis complete.');
                        }
                    } catch (_) { }
                }
            }
            // Process any remaining data in buffer
            if (buffer && buffer.startsWith('data:')) {
                try {
                    const chunk = JSON.parse(buffer.slice(5).trim());
                    if (chunk.token) rawMarkdown += chunk.token;
                    if (content) content.innerHTML = this._renderMarkdown(rawMarkdown);
                    if (chunk.done) this.currentPcapData.ai_expert_insight = rawMarkdown;
                } catch (_) { }
            }
        } catch (e) {
            if (loading) loading.style.display = 'none';
            if (empty) empty.style.display = 'block';
            Toast.error('RCA failed: ' + e.message);
        }
    },

    /**
     * Lightweight inline Markdown → HTML renderer.
     */
    _renderMarkdown(md) {
        const lines = md.split('\n');
        let html = '';
        let inList = false;
        for (const rawLine of lines) {
            let line = rawLine;
            if (line.startsWith('### ')) {
                if (inList) { html += '</ul>'; inList = false; }
                html += `<h3 style="color:var(--accent);margin:20px 0 8px;font-size:1rem;text-transform:uppercase;letter-spacing:1px;">${line.slice(4)}</h3>`;
                continue;
            }
            if (line.startsWith('## ')) {
                if (inList) { html += '</ul>'; inList = false; }
                html += `<h2 style="color:var(--accent);margin:20px 0 8px;">${line.slice(3)}</h2>`;
                continue;
            }
            if (line.match(/^[-*] /)) {
                if (!inList) { html += '<ul style="padding-left:20px;margin:8px 0;">'; inList = true; }
                line = `<li style="margin:4px 0;">${this._inlineMd(line.slice(2))}</li>`;
                html += line;
                continue;
            }
            if (inList) { html += '</ul>'; inList = false; }
            if (line.trim() === '') { html += '<br>'; continue; }
            html += `<p style="margin:6px 0;line-height:1.65;">${this._inlineMd(line)}</p>`;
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

    /** Map protocol name to CSS class for row color accent */
    _protoClass(protocol) {
        const p = (protocol || '').toUpperCase();
        if (p.includes('DOIP')) return 'proto-row-doip';
        if (p.includes('CAN')) return 'proto-row-can';
        if (p.includes('SOME')) return 'proto-row-someip';
        if (p.includes('IPSEC') || p === 'ESP' || p === 'AH') return 'proto-row-ipsec';
        if (p.includes('PTP')) return 'proto-row-ptp';
        if (p.includes('MACSEC')) return 'proto-row-macsec';
        if (p.includes('ISAKMP')) return 'proto-row-isakmp';
        if (p.includes('ARP')) return 'proto-row-arp';
        if (p.includes('ICMP')) return 'proto-row-icmp';
        if (p.includes('AVTP') || p.includes('TSN')) return 'proto-row-tsn';
        if (p.includes('LIN')) return 'proto-row-lin';
        if (p.includes('FLEXRAY') || p === 'FR') return 'proto-row-flexray';
        if (p === 'TCP') return 'proto-row-tcp';
        if (p === 'UDP') return 'proto-row-udp';
        if (p.includes('ISO_TP') || p.includes('ISOTP')) return 'proto-row-isotp';
        if (p.includes('SECOC')) return 'proto-row-secoc';
        if (p.includes('TLS')) return 'proto-row-tls';
        if (p.includes('UDS')) return 'proto-row-uds';
        return '';
    },

    /** Animate the AIS ring gauge with score 0-100 */
    _updateAisRing(score) {
        const fill = document.getElementById('ais-ring-fill');
        const label = document.getElementById('ais-ring-label');
        if (!fill || !label) return;
        const r = 22;
        const circumference = 2 * Math.PI * r;
        const offset = circumference - (score / 100) * circumference;
        fill.style.strokeDasharray = circumference;
        fill.style.strokeDashoffset = offset;
        const color = score > 80 ? '#10B981' : score > 50 ? '#F59E0B' : '#EF4444';
        fill.style.stroke = color;
        label.textContent = score;
        label.style.color = color;
    },

    async exportPcapReport(format) {
        if (!this.currentPcapData) return;
        try {
            const res = await ApiClient.post('/api/reports/generate', { tool_name: "Automotive PCAP Analyzer", data: this.currentPcapData, format });
            if (res.url) window.open(res.url, '_blank');
            else Toast.error('Report generation failed: no URL returned.');
        } catch (e) { Toast.error('Report generation failed: ' + e.message); }
    },

    /**
     * Renders a static network topology map (not live streaming, but based on captured conversations).
     * Fixed: node statistics now count both src and dst, edges are deduplicated.
     */
    _renderTopologyMap(data) {
        const mapContainer = document.getElementById('pcap-live-map');
        if (!mapContainer || !window.Plotly) return;
        mapContainer.style.display = 'block';

        const nodes = {};

        // First pass: collect all unique IPs/MACs and count bidirectional stats
        data.packets.forEach(p => {
            let src = p.src_ip || p.src_mac || 'UNKNOWN';
            let dst = p.dst_ip || p.dst_mac || 'UNKNOWN';

            if (src === 'INTERNAL' || src === 'UNKNOWN') src = 'INTERNAL_BUS';
            if (dst === 'INTERNAL' || dst === 'UNKNOWN') dst = 'INTERNAL_BUS';

            const proto = p.protocol;

            // Source node
            if (!nodes[src]) nodes[src] = { count: 0, bytes: 0, protos: {} };
            nodes[src].count++;
            nodes[src].bytes += p.length;
            nodes[src].protos[proto] = (nodes[src].protos[proto] || 0) + 1;

            // Destination node (FIX: count both directions)
            if (!nodes[dst]) nodes[dst] = { count: 0, bytes: 0, protos: {} };
            nodes[dst].count++;
            nodes[dst].bytes += p.length;
            nodes[dst].protos[proto] = (nodes[dst].protos[proto] || 0) + 1;
        });

        const nodeKeys = Object.keys(nodes);
        if (nodeKeys.length === 0) return;

        // Deduplicate edges (FIX: use Set of sorted pairs)
        const edgeSet = new Set();
        const edgesX = [];
        const edgesY = [];

        const nodeX = [];
        const nodeY = [];
        const hoverTexts = [];
        const markerColors = [];
        const markerSizes = [];

        // Circular layout (angle proportional to index)
        nodeKeys.forEach((ip, i) => {
            const angle = (i / nodeKeys.length) * 2 * Math.PI;
            const x = Math.cos(angle) * 10;
            const y = Math.sin(angle) * 10;
            nodeX.push(x);
            nodeY.push(y);

            const n = nodes[ip];
            let domProto = 'Other';
            let maxC = 0;
            for (const [pr, c] of Object.entries(n.protos)) {
                if (c > maxC) { maxC = c; domProto = pr; }
            }

            hoverTexts.push(`${ip}<br>Dominant: ${domProto}<br>Packets: ${n.count}<br>Bytes: ${n.bytes}`);
            markerSizes.push(Math.min(40, Math.max(10, Math.log10(n.bytes + 1) * 5)));

            let color = '#22d3ee'; // Default Cyan
            const p = domProto.toUpperCase();
            if (p.includes("CAN")) color = "#fbbf24";
            else if (p.includes("DOIP")) color = "#f472b6";
            else if (p.includes("SOME")) color = "#a78bfa";
            else if (p.includes("XCP")) color = "#4ade80";
            else if (p.includes("DLT")) color = "#8b5cf6";
            else if (p.includes("MACSEC") || p.includes("IPSEC")) color = "#ef4444";
            else if (p.includes("PTP")) color = "#14b8a6";
            else if (p.includes("ISAKMP")) color = "#f97316";
            else if (p.includes("UDS") || p.includes("ISO_TP") || p.includes("ISOTP")) color = "#ea580c";
            else if (p.includes("SECOC")) color = "#dc2626";
            else if (p.includes("TLS")) color = "#ec4899";
            else if (p.includes("LIN")) color = "#84cc16";
            else if (p.includes("FLEXRAY")) color = "#10b981";
            else if (p.includes("AVB") || p.includes("AVTP") || p.includes("TSN")) color = "#0ea5e9";
            else if (p.includes("ARP")) color = "#6366f1";
            else if (p.includes("ICMP")) color = "#94a3b8";
            else if (p === "TCP") color = "#3b82f6";
            else if (p === "UDP") color = "#06b6d4";

            markerColors.push(color);
        });

        // Build edges from conversations, deduplicated
        if (data.conversations) {
            data.conversations.forEach(c => {
                let parts = c.interaction.split(' <-> ').map(p => (p === 'INTERNAL' || p === 'UNKNOWN' || p === '-') ? 'INTERNAL_BUS' : p);
                if (parts.length === 2) {
                    let [a, b] = parts;
                    // Ensure both nodes exist in our node set
                    if (nodes[a] && nodes[b]) {
                        const key = `${a}|${b}`;
                        const revKey = `${b}|${a}`;
                        if (!edgeSet.has(key) && !edgeSet.has(revKey)) {
                            edgeSet.add(key);
                            const i1 = nodeKeys.indexOf(a);
                            const i2 = nodeKeys.indexOf(b);
                            if (i1 >= 0 && i2 >= 0) {
                                edgesX.push(nodeX[i1], nodeX[i2], null);
                                edgesY.push(nodeY[i1], nodeY[i2], null);
                            }
                        }
                    }
                }
            });
        }

        const traceEdges = {
            x: edgesX, y: edgesY, mode: 'lines',
            line: { color: 'rgba(255,255,255,0.15)', width: 1 },
            hoverinfo: 'none'
        };
        const traceNodes = {
            x: nodeX, y: nodeY, mode: 'markers',
            marker: { size: markerSizes, color: markerColors, line: { color: '#000', width: 2 } },
            hoverinfo: 'text', hovertext: hoverTexts,
            textfont: { color: '#888', size: 10 }
        };

        const layout = {
            title: { text: 'Network Topology (based on captured conversations)', font: { color: '#aaa', size: 12 } },
            paper_bgcolor: 'transparent', plot_bgcolor: 'transparent',
            showlegend: false,
            margin: { t: 30, b: 20, l: 20, r: 20 },
            xaxis: { visible: false, range: [-15, 15] }, yaxis: { visible: false, range: [-15, 15] },
            dragmode: 'pan'
        };

        Plotly.newPlot(mapContainer, [traceEdges, traceNodes], layout, { displayModeBar: false, responsive: true });
    }
};