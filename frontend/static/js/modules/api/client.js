/**
 * QA Forge API Client
 * Centralized fetch wrapper for all backend interactions.
 */
export const ApiClient = {
    async post(endpoint, body, isFormData = false) {
        const headers = isFormData ? {} : { 'Content-Type': 'application/json' };
        const response = await fetch(endpoint, {
            method: 'POST',
            headers: headers,
            body: isFormData ? body : JSON.stringify(body)
        });
        return await response.json();
    },

    async get(endpoint) {
        const response = await fetch(endpoint);
        return await response.json();
    }
};
