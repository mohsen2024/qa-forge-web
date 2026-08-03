/**
 * QA Forge Toast Notification System
 * Replaces all native alert() calls with styled, auto-dismissing toasts.
 * Usage: Toast.show('message', 'success' | 'error' | 'warning' | 'info')
 */
const ICONS = {
    success: '✓',
    error:   '✕',
    warning: '⚠',
    info:    'ℹ',
};

export const Toast = {
    _container: null,

    _getContainer() {
        if (!this._container) {
            this._container = document.getElementById('toast-container');
            if (!this._container) {
                this._container = document.createElement('div');
                this._container.id = 'toast-container';
                document.body.appendChild(this._container);
            }
        }
        return this._container;
    },

    show(message, type = 'info', durationMs = 4500) {
        const container = this._getContainer();

        const toast = document.createElement('div');
        toast.className = `toast toast-${type}`;
        toast.innerHTML = `
            <span class="toast-icon">${ICONS[type] || ICONS.info}</span>
            <span style="flex:1; line-height:1.4;">${message}</span>
            <button class="toast-close" aria-label="Dismiss">✕</button>
        `;

        const dismiss = () => {
            toast.classList.add('removing');
            toast.addEventListener('animationend', () => toast.remove(), { once: true });
        };

        toast.querySelector('.toast-close').addEventListener('click', dismiss);
        container.appendChild(toast);

        if (durationMs > 0) {
            setTimeout(dismiss, durationMs);
        }
    },

    success(msg, ms) { this.show(msg, 'success', ms); },
    error(msg, ms)   { this.show(msg, 'error',   ms); },
    warning(msg, ms) { this.show(msg, 'warning', ms); },
    info(msg, ms)    { this.show(msg, 'info',    ms); },
};
