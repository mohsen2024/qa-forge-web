import { ApiClient } from '../api/client.js';

/**
 * QA Forge Test Gen Manager
 */
export const TestGenManager = {
    currentTestGenFile: null,
    _pollInterval: null,    // guard: holds setInterval id so it can always be cleared

    handleTestGenFileUpload(e) {
        if (e.target.files.length > 0) {
            this.currentTestGenFile = e.target.files[0];
            document.getElementById('testgen-filename').innerText = this.currentTestGenFile.name;
        }
    },

    async generateTests() {
        const btn = document.getElementById('btn-testgen-run');
        const content = document.getElementById('testgen-content')?.value?.trim();
        if (!content && !this.currentTestGenFile) { alert('Please provide a description or attach a spec file.'); return; }
        const orig = btn.innerHTML;
        btn.innerHTML = '<span class="loading-spinner" style="width:14px;height:14px;border-width:2px;"></span> Generating...';
        btn.disabled = true;

        const jobsEl = document.getElementById('testgen-jobs-list');
        if (jobsEl) jobsEl.innerHTML = '<div style="padding:12px; color:var(--accent); font-size:0.85rem;">⏳ Generating test suite...</div>';

        try {
            let payload = new FormData();
            let isForm = true;
            if (this.currentTestGenFile) {
                payload.append('file', this.currentTestGenFile);
            }
            payload.append('content', content || '');
            payload.append('framework', document.getElementById('testgen-framework')?.value || 'pytest');
            payload.append('max_cases', document.getElementById('testgen-max')?.value || '5');
            let data = await ApiClient.post('/api/test-gen/generate', payload, isForm);
            if (data.error) { alert('Error: ' + data.error); return; }
            
            if (data.job_id) {
                // FIX: bounded polling — max 500 polls × 2 s = 1000-second ceiling.
                // Ensures the frontend waits long enough for the new 900s backend timeout.
                const MAX_POLLS = 500;
                const POLL_MS   = 2000;
                let totalPolls  = 0;
                let networkFails = 0;
                let status = data.status;

                const startedAt = Date.now();
                const _elapsed = () => Math.round((Date.now() - startedAt) / 1000);

                while (status === 'running' || status === 'pending') {
                    if (totalPolls >= MAX_POLLS) {
                        throw new Error(
                            `Test generation timed out after ${_elapsed()}s (${totalPolls} polls). ` +
                            'The LLM may be overloaded — please try again or reduce Max Cases.'
                        );
                    }

                    await new Promise(resolve => setTimeout(resolve, POLL_MS));
                    totalPolls++;

                    // Update spinner with elapsed time so the user knows it's alive
                    if (jobsEl) {
                        jobsEl.innerHTML = `<div style="padding:12px; color:var(--accent); font-size:0.85rem;">` +
                            `⏳ Generating test suite… ${_elapsed()}s elapsed (poll ${totalPolls}/${MAX_POLLS})</div>`;
                    }

                    try {
                        let jobData = await ApiClient.get('/api/test-gen/job/' + data.job_id);
                        if (jobData.error) { throw new Error(jobData.error); }

                        status = jobData.status;
                        networkFails = 0; // only reset on successful HTTP call

                        if (status === 'done') {
                            // FIX: null result means SafeParser failed — surface the stored error
                            if (!jobData.result || Object.keys(jobData.result).length === 0) {
                                const reason = jobData.error || jobData.raw_response?.slice(0, 200) || 'No parseable result returned by the model.';
                                throw new Error('Generation completed but result was empty: ' + reason);
                            }
                            data = jobData.result;
                            break;
                        } else if (status === 'error') {
                            throw new Error('Generation Failed: ' + (jobData.error || 'Unknown error'));
                        }
                    } catch (pollErr) {
                        networkFails++;
                        console.warn(`Poll ${totalPolls} failed (${networkFails} consecutive): ${pollErr.message}`);
                        // Only abort on persistent network failures, not a single blip
                        if (networkFails > 5) throw pollErr;
                    }
                }
            }
            this.renderTestGenResults(data);
        } catch (e) {
            alert('Test generation failed: ' + e.message);
        } finally {
            btn.innerHTML = orig;
            btn.disabled = false;
            if (jobsEl) jobsEl.innerHTML = '<div style="text-align:center;opacity:0.4;padding:20px;">No pending generations</div>';
        }
    },

    renderTestGenResults(data) {
        const resultsEl = document.getElementById('testgen-results');
        if (resultsEl) resultsEl.style.display = 'block';
        const summaryEl = document.getElementById('testgen-summary');
        if (summaryEl) summaryEl.innerHTML = `<p style="font-size:0.95rem; line-height:1.6;">${data.summary || ''}</p>`;
        const casesEl = document.getElementById('testgen-cases');
        if (casesEl && data.test_cases) {
            casesEl.innerHTML = '';
            data.test_cases.forEach((tc, i) => {
                const card = document.createElement('div');
                card.className = 'card';
                // Build robust, dynamic premium UI using modern CSS tokens
                const asilBadge = tc.asil_level ? `<span class="badge badge-warning" style="margin-left:8px;">${tc.asil_level}</span>` : '';
                const categoryBadge = `<span class="badge badge-info">${tc.category || 'functional'}</span>`;
                
                let detailsHtml = '';
                
                // Handle both arrays (legacy) and strings (flattened schema for LLM stability)
                let preconditionsHtml = '';
                if (tc.preconditions) {
                    if (Array.isArray(tc.preconditions) && tc.preconditions.length > 0) {
                        preconditionsHtml = tc.preconditions.map(p => `<li>${p}</li>`).join('');
                    } else if (typeof tc.preconditions === 'string' && tc.preconditions.trim() !== '') {
                        preconditionsHtml = `<li>${tc.preconditions}</li>`;
                    }
                }
                if (preconditionsHtml) {
                    detailsHtml += `<h5 style="margin: 12px 0 4px; color: var(--text-muted); font-size: 0.8rem; text-transform: uppercase;">Preconditions</h5>
                                    <ul style="margin: 0 0 12px 20px; font-size: 0.85rem; color: var(--text-primary);">
                                        ${preconditionsHtml}
                                    </ul>`;
                }

                let stepsHtml = '';
                if (tc.steps) {
                    if (Array.isArray(tc.steps) && tc.steps.length > 0) {
                        stepsHtml = tc.steps.map(s => `<li>${s}</li>`).join('');
                    } else if (typeof tc.steps === 'string' && tc.steps.trim() !== '') {
                        stepsHtml = `<li>${tc.steps}</li>`;
                    }
                }
                if (stepsHtml) {
                    detailsHtml += `<h5 style="margin: 12px 0 4px; color: var(--text-muted); font-size: 0.8rem; text-transform: uppercase;">Steps</h5>
                                    <ol style="margin: 0 0 12px 20px; font-size: 0.85rem; color: var(--text-primary);">
                                        ${stepsHtml}
                                    </ol>`;
                }
                if (tc.fault_injection) {
                    detailsHtml += `<h5 style="margin: 12px 0 4px; color: var(--error); font-size: 0.8rem; text-transform: uppercase;">Fault Injection</h5>
                                    <p style="margin: 0 0 12px 0; font-size: 0.85rem; color: #fca5a5;">${tc.fault_injection}</p>`;
                }
                if (tc.expected_result) {
                    detailsHtml += `<h5 style="margin: 12px 0 4px; color: var(--success); font-size: 0.8rem; text-transform: uppercase;">Expected Result</h5>
                                    <p style="margin: 0 0 16px 0; font-size: 0.85rem; color: #86efac;">${tc.expected_result}</p>`;
                }

                card.innerHTML = `
                    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:16px; border-bottom: 1px solid var(--border); padding-bottom: 12px;">
                        <h4 style="margin:0; font-size:1.05rem; display:flex; align-items:center;">
                            TC-${String(i+1).padStart(3,'0')}: ${tc.name || 'Test Case'}
                            ${asilBadge}
                        </h4>
                        <div>${categoryBadge}</div>
                    </div>
                    ${detailsHtml}
                    <div style="background:var(--bg-card); padding:16px; border-radius:8px; border: 1px solid rgba(255,255,255,0.05);">
                        <div style="font-size:0.75rem; text-transform:uppercase; letter-spacing:1px; margin-bottom:8px; color:var(--accent);">Automation Script</div>
                        <pre style="margin:0; font-family:'JetBrains Mono', monospace; font-size:0.8rem; overflow-x:auto; color:var(--text-primary);">${tc.code || '// No script generated'}</pre>
                    </div>
                `;
                casesEl.appendChild(card);
            });
        }
    },

    async exportTestGenReport(format) {
        alert("Generating " + format.toUpperCase() + " report for test suite...");
    }
};
