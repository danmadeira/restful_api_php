'use strict';

document.addEventListener('DOMContentLoaded', () => {
    const sidebar = document.getElementById('app-sidebar');
    const toggleButtons = document.querySelectorAll('[data-sidebar-toggle]');

    toggleButtons.forEach((button) => {
        button.addEventListener('click', () => {
            if (sidebar) {
                sidebar.classList.toggle('is-open');
            }
        });
    });

    document.querySelectorAll('[data-dismiss-alert]').forEach((button) => {
        button.addEventListener('click', () => {
            const alert = button.closest('.alert');
            if (alert) {
                alert.remove();
            }
        });
    });

    document.querySelectorAll('form[data-confirm]').forEach((form) => {
        form.addEventListener('submit', (event) => {
            const message = form.getAttribute('data-confirm') || 'Tem certeza que deseja continuar?';
            if (!window.confirm(message)) {
                event.preventDefault();
            }
        });
    });

    // Botões de cópia para snippets (ex.: comandos curl na documentação)
    document.querySelectorAll('[data-copy-target]').forEach((button) => {
        button.addEventListener('click', async () => {
            const targetId = button.getAttribute('data-copy-target');
            if (!targetId) {
                return;
            }
            const targetEl = document.getElementById(targetId);
            if (!targetEl) {
                return;
            }

            const text = targetEl.textContent || '';
            const originalLabel = button.textContent || 'Copiar';

            try {
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    await navigator.clipboard.writeText(text);
                } else {
                    const helper = document.createElement('textarea');
                    helper.value = text;
                    document.body.appendChild(helper);
                    helper.select();
                    document.execCommand('copy');
                    helper.remove();
                }
                button.textContent = 'Copiado!';
                window.setTimeout(() => {
                    button.textContent = originalLabel;
                }, 1800);
            } catch (_err) {
                button.textContent = 'Falha ao copiar';
                window.setTimeout(() => {
                    button.textContent = originalLabel;
                }, 1800);
            }
        });
    });

    // Prefixo de URL (vazio quando instalado na raiz, ou "/caminho" quando em subcaminho)
    const appBasePathMeta = document.querySelector('meta[name="app-base-path"]');
    const rawBasePath = appBasePathMeta ? (appBasePathMeta.getAttribute('content') || '').trim() : '';
    const appBasePath = (rawBasePath.startsWith('/') && !rawBasePath.startsWith('//') && !rawBasePath.startsWith('/\\'))
        ? (rawBasePath === '/' ? '' : rawBasePath.replace(/\/+$/, ''))
        : '';

    // Testador Integrado de API (client-side fetch() contra mesma origem /api/...)
    document.querySelectorAll('[data-api-tester]').forEach((tester) => {
        const httpMethod = (tester.getAttribute('data-http-method') || 'GET').toUpperCase();
        const routeTemplate = tester.getAttribute('data-route-path') || '/api/';
        const submitBtn = tester.querySelector('[data-tester-submit]');
        const queryInput = tester.querySelector('[data-tester-query]');
        const bearerInput = tester.querySelector('[data-tester-bearer]');
        const headersInput = tester.querySelector('[data-tester-headers]');
        const bodyInput = tester.querySelector('[data-tester-body]');
        const urlPreviewEl = tester.querySelector('[data-tester-url-preview]');
        const resultBox = tester.querySelector('[data-tester-result]');
        const statusBadge = tester.querySelector('[data-tester-status]');
        const durationBadge = tester.querySelector('[data-tester-duration]');
        const resolvedUrlEl = tester.querySelector('[data-tester-resolved-url]');
        const resHeadersEl = tester.querySelector('[data-tester-res-headers]');
        const resBodyEl = tester.querySelector('[data-tester-res-body]');
        const paramInputs = tester.querySelectorAll('[data-tester-param]');

        const buildTargetUrl = () => {
            let resolvedPath = routeTemplate;
            paramInputs.forEach((input) => {
                const paramName = input.getAttribute('data-tester-param') || '';
                const rawVal = (input.value || '').trim();
                if (paramName !== '') {
                    resolvedPath = resolvedPath.replace(
                        '{' + paramName + '}',
                        encodeURIComponent(rawVal !== '' ? rawVal : '1')
                    );
                }
            });

            const qs = queryInput ? queryInput.value.trim().replace(/^\?/, '') : '';
            return qs !== '' ? resolvedPath + '?' + qs : resolvedPath;
        };

        const refreshPreview = () => {
            if (urlPreviewEl) {
                urlPreviewEl.textContent = 'URL: ' + appBasePath + buildTargetUrl();
            }
        };

        paramInputs.forEach((input) => input.addEventListener('input', refreshPreview));
        if (queryInput) {
            queryInput.addEventListener('input', refreshPreview);
        }
        refreshPreview();

        if (!submitBtn) {
            return;
        }

        submitBtn.addEventListener('click', async () => {
            const logicalUrl = buildTargetUrl();
            if (!logicalUrl.startsWith('/api/')) {
                window.alert('Por segurança, o API Tester só pode chamar rotas locais sob /api/...');
                return;
            }
            const targetUrl = appBasePath + logicalUrl;

            const headers = { Accept: 'application/json' };
            const bearer = bearerInput ? bearerInput.value.trim() : '';
            if (bearer !== '') {
                headers.Authorization = 'Bearer ' + bearer;
            }

            if (headersInput && headersInput.value.trim() !== '') {
                try {
                    const parsedHeaders = JSON.parse(headersInput.value.trim());
                    if (parsedHeaders && typeof parsedHeaders === 'object' && !Array.isArray(parsedHeaders)) {
                        Object.entries(parsedHeaders).forEach(([k, v]) => {
                            if (typeof k === 'string' && typeof v === 'string') {
                                headers[k] = v;
                            }
                        });
                    } else {
                        window.alert('Os cabeçalhos extras devem ser um objeto JSON válido.');
                        return;
                    }
                } catch (_err) {
                    window.alert('JSON inválido no campo de cabeçalhos extras.');
                    return;
                }
            }

            const fetchOptions = {
                method: httpMethod,
                headers,
                credentials: 'omit',
            };

            if (bodyInput && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(httpMethod)) {
                const rawBody = bodyInput.value.trim();
                if (rawBody !== '') {
                    if (!Object.keys(headers).some((k) => k.toLowerCase() === 'content-type')) {
                        headers['Content-Type'] = 'application/json';
                    }
                    fetchOptions.body = rawBody;
                }
            }

            submitBtn.disabled = true;
            const startedAt = performance.now();

            try {
                const response = await fetch(targetUrl, fetchOptions);
                const elapsedMs = Math.round(performance.now() - startedAt);
                const rawText = await response.text();

                if (resultBox) {
                    resultBox.classList.remove('is-hidden');
                }
                if (resolvedUrlEl) {
                    resolvedUrlEl.textContent = httpMethod + ' ' + targetUrl;
                }
                if (durationBadge) {
                    durationBadge.textContent = elapsedMs + ' ms';
                }
                if (statusBadge) {
                    statusBadge.textContent = 'HTTP ' + response.status + ' ' + response.statusText;
                    statusBadge.className = 'badge ' + (
                        response.status >= 200 && response.status < 300
                            ? 'badge-success'
                            : response.status >= 500
                                ? 'badge-danger'
                                : 'badge-warning'
                    );
                }

                if (resHeadersEl) {
                    const headerLines = [];
                    response.headers.forEach((value, key) => {
                        headerLines.push(key + ': ' + value);
                    });
                    resHeadersEl.textContent = headerLines.join('\n') || '(sem cabeçalhos)';
                }

                if (resBodyEl) {
                    if (rawText === '') {
                        resBodyEl.textContent = '(corpo vazio)';
                    } else {
                        try {
                            const formatted = JSON.stringify(JSON.parse(rawText), null, 2);
                            resBodyEl.textContent = formatted;
                        } catch (_parseErr) {
                            resBodyEl.textContent = rawText;
                        }
                    }
                }
            } catch (networkErr) {
                if (resultBox) {
                    resultBox.classList.remove('is-hidden');
                }
                if (statusBadge) {
                    statusBadge.textContent = 'Erro de rede';
                    statusBadge.className = 'badge badge-danger';
                }
                if (resHeadersEl) {
                    resHeadersEl.textContent = '';
                }
                if (resBodyEl) {
                    resBodyEl.textContent = String(networkErr);
                }
            } finally {
                submitBtn.disabled = false;
            }
        });
    });
});
