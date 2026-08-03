import { ApiClient } from '../api/client.js';

/**
 * QA Forge Settings Manager
 * Manages LLM Provider configuration and status.
 */
export const SettingsManager = {
    currentProvider: 'ollama',

    async init() {
        await this.loadConfig();
        await this.checkStatus();
    },

    async loadConfig() {
        try {
            const config = await ApiClient.get('/api/settings/llm');
            this.currentProvider = config.provider;
            if (document.getElementById('config-base-url')) {
                document.getElementById('config-base-url').value = config.base_url || 'http://localhost:11434';
                document.getElementById('config-model-manual').value = config.model;
                document.getElementById('config-openai-key').value = config.openai_api_key || '';
                document.getElementById('config-openai-model').value = config.model || 'gpt-4o-mini';
                document.getElementById('config-anthropic-key').value = config.anthropic_api_key || '';
                document.getElementById('config-anthropic-model').value = config.model || 'claude-3-haiku-20240307';
            }
            this.setProvider(this.currentProvider);
        } catch (e) {
            console.error('Failed to load settings', e);
        }
    },

    async checkStatus() {
        try {
            const data = await ApiClient.get('/api/settings/llm/status');
            const headerIndicator = document.querySelector('#header-llm-status .status-indicator');
            const headerText = document.querySelector('#header-llm-status .status-text');
            if (data.connected) {
                headerIndicator.style.background = 'var(--success)';
                headerText.innerText = `LLM: ${data.provider} (${data.model})`;
            } else {
                headerIndicator.style.background = 'var(--error)';
                headerText.innerText = `LLM: ${data.provider} (Disconnected)`;
            }
            const expertStatus = document.getElementById('expert-status');
            if (expertStatus) {
                const indicator = expertStatus.querySelector('.status-indicator');
                const text = expertStatus.querySelector('.status-text');
                const btn = document.getElementById('btn-train-expert');
                const pcapBtn = document.getElementById('pcap-train-expert-btn');
                if (data.has_expert) {
                    indicator.style.background = 'var(--success)';
                    text.innerText = 'qa-audit-expert: Specialized';
                    if (btn) btn.innerText = 'Re-Build Expert';
                    if (pcapBtn) pcapBtn.style.display = 'none';
                } else if (data.provider === 'ollama' && data.connected) {
                    indicator.style.background = 'var(--warning)';
                    text.innerText = 'qa-audit-expert: Ready to Build';
                    if (btn) btn.innerText = 'Build Expert Model';
                    if (pcapBtn) pcapBtn.style.display = 'flex';
                } else {
                    indicator.style.background = 'rgba(255,255,255,0.1)';
                    text.innerText = data.provider === 'ollama' ? 'Ollama Not Connected' : 'Specialization unavailable for cloud models';
                    if (btn) btn.disabled = (data.provider !== 'ollama');
                    if (pcapBtn) pcapBtn.style.display = 'none';
                }
            }
        } catch (e) {
            console.warn('Settings check failed', e);
        }
    },

    showSettings() {
        this.loadConfig();
        document.getElementById('settings-modal').style.display = 'flex';
    },

    hideSettings() {
        document.getElementById('settings-modal').style.display = 'none';
        document.getElementById('settings-message').innerText = '';
    },

    async setProvider(provider) {
        this.currentProvider = provider;
        document.querySelectorAll('.toggle-btn').forEach(btn => btn.classList.remove('active'));
        const btn = document.getElementById(`btn-${provider}`);
        if (btn) btn.classList.add('active');
        const ollamaSet = document.getElementById('ollama-settings');
        const openaiSet = document.getElementById('openai-settings');
        const anthropicSet = document.getElementById('anthropic-settings');
        const expertSect = document.getElementById('expert-training-section');
        if (ollamaSet) ollamaSet.style.display = provider === 'ollama' ? 'block' : 'none';
        if (openaiSet) openaiSet.style.display = provider === 'openai' ? 'block' : 'none';
        if (anthropicSet) anthropicSet.style.display = provider === 'anthropic' ? 'block' : 'none';
        if (expertSect) expertSect.style.display = provider === 'ollama' ? 'block' : 'none';
    },

    async saveSettings() {
        const btn = document.querySelector('.modal-actions .btn-primary');
        const orig = btn.innerText;
        btn.innerText = 'Saving...';
        const payload = {
            provider: this.currentProvider,
            model: this.currentProvider === 'ollama' ? document.getElementById('config-model-manual').value :
                   (this.currentProvider === 'openai' ? document.getElementById('config-openai-model').value :
                    document.getElementById('config-anthropic-model').value),
            base_url: document.getElementById('config-base-url').value,
            openai_api_key: document.getElementById('config-openai-key').value,
            anthropic_api_key: document.getElementById('config-anthropic-key').value
        };
        try {
            const res = await ApiClient.post('/api/settings/llm', payload);
            if (res.status === 'updated') {
                document.getElementById('settings-message').innerText = 'Settings saved successfully!';
                document.getElementById('settings-message').style.color = 'var(--success)';
                await this.checkStatus();
                setTimeout(() => this.hideSettings(), 1000);
            }
        } catch (e) {
            document.getElementById('settings-message').innerText = 'Error: ' + e.message;
            document.getElementById('settings-message').style.color = 'var(--error)';
        } finally {
            btn.innerText = orig;
        }
    },

    async testConnection() {
        const btn = document.getElementById('btn-test');
        const orig = btn.innerText;
        btn.innerText = 'Testing...';
        await this.saveSettings();
        await this.checkStatus();
        const data = await ApiClient.get('/api/settings/llm/status');
        if (data.connected) {
            alert(`Success! Connected to ${data.provider} (${data.model})`);
        } else {
            alert(`Connection Failed: ${data.error || 'Unknown error'}`);
        }
        btn.innerText = orig;
    },

    async trainExpertModel() {
        const btn = document.getElementById('btn-train-expert');
        const orig = btn.innerText;
        btn.innerText = 'Building Persona...';
        btn.disabled = true;
        try {
            const res = await ApiClient.post('/api/settings/llm/train', {});
            if (res.status === 'success') {
                alert("Expert model 'qa-audit-expert' created successfully in Ollama!");
                await this.checkStatus();
            } else {
                alert("Training failed: " + res.message);
            }
        } catch (e) {
            alert("Training failed: " + e.message);
        } finally {
            btn.innerText = orig;
            btn.disabled = false;
        }
    }
};
