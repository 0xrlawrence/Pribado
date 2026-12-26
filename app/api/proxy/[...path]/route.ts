import { NextRequest, NextResponse } from 'next/server';
import { serverEnclave } from '@/services/serverEnclave';
import { auditService } from '@/services/auditService';
import { httpsOrigin, resolveRoute } from '@/services/proxyTarget';

export async function POST(req: NextRequest, segmentData: { params: Promise<{ path: string[] }> }) {
    const params = await segmentData.params;
    return handleProxy(req, params.path);
}

export async function GET(req: NextRequest, segmentData: { params: Promise<{ path: string[] }> }) {
    const params = await segmentData.params;
    return handleProxy(req, params.path);
}

async function handleProxy(req: NextRequest, pathSegments: string[]) {
    try {
        const enclaveKey = req.headers.get('x-enclave-key');
        const enclaveOwner = req.headers.get('x-enclave-owner');
        if (enclaveKey && enclaveOwner) {
            serverEnclave.setSessionKey(enclaveKey, enclaveOwner);
        }

        const authHeader = req.headers.get('authorization');
        const xApiKey = req.headers.get('x-api-key');

        let pribadoKey: string | null = null;
        if (authHeader?.startsWith('Bearer priv_')) {
            pribadoKey = authHeader.replace('Bearer ', '').trim();
        } else if (xApiKey?.startsWith('priv_')) {
            pribadoKey = xApiKey.trim();
        }

        if (!pribadoKey) {
            return NextResponse.json({ error: 'Missing or invalid Pribado Key' }, { status: 401 });
        }

        // SECURITY: never return the new key here. Whoever holds the old one would get it.
        if (serverEnclave.checkAndRotate(pribadoKey)) {
            return NextResponse.json({
                error: 'Key has been rotated',
                message: 'Your Pribado key was rotated. Check your webhook or dashboard for the new key.'
            }, { status: 401 });
        }

        const route = resolveRoute(pathSegments);
        const binding = serverEnclave.getBinding(pribadoKey);
        const realKey = binding && serverEnclave.getRealKey(pribadoKey);

        if (!binding || !realKey) {
            return NextResponse.json({
                error: 'Enclave context missing. Please re-provision this key via the dashboard.'
            }, { status: 403 });
        }

        // SECURITY: the real key only ever goes to the provider it was activated for
        const providerKey = route.provider;
        if (binding.provider !== providerKey) {
            return NextResponse.json({ error: `This key was not activated for ${providerKey}` }, { status: 403 });
        }

        const targetBase = route.baseUrl ?? binding.targetUrl;
        if (!targetBase) {
            return NextResponse.json({
                error: 'This Supabase key has no project URL. Deactivate it, then activate it again with one.'
            }, { status: 403 });
        }

        // The header is optional now. It can confirm the stored project, not change it.
        const supabaseUrl = req.headers.get('x-supabase-url');
        if (providerKey === 'supabase' && supabaseUrl && httpsOrigin(supabaseUrl) !== targetBase) {
            return NextResponse.json({ error: 'x-supabase-url does not match the project of this key' }, { status: 400 });
        }

        const upstreamPath = route.path;
        let targetUrl = `${targetBase}/${upstreamPath}`;
        console.log(`[Proxy] Routing request to ${targetUrl}`);

        const headers = new Headers(req.headers);
        headers.delete('x-api-key');
        headers.delete('authorization');
        headers.delete('x-enclave-key');
        headers.delete('x-enclave-owner');
        headers.delete('x-supabase-url');

        if (providerKey === 'anthropic') {
            headers.set('x-api-key', realKey);
        } else if (providerKey === 'google') {
            const url = new URL(targetUrl);
            url.searchParams.set('key', realKey);
            targetUrl = url.toString();
        } else if (providerKey === 'brave') {
            headers.set('X-Subscription-Token', realKey);
        } else if (providerKey === 'serper') {
            headers.set('X-API-KEY', realKey);
        } else if (providerKey === 'supabase') {
            // Supabase uses apikey header AND Authorization Bearer
            headers.set('apikey', realKey);
            headers.set('Authorization', `Bearer ${realKey}`);
        } else {
            headers.set('Authorization', `Bearer ${realKey}`);
        }

        headers.set('Content-Type', 'application/json');

        const UNSAFE_HEADERS = [
            'host', 'connection', 'upgrade', 'keep-alive', 'transfer-encoding',
            'content-length', 'expect', 'proxy-connection', 'user-agent', 'accept-encoding'
        ];
        UNSAFE_HEADERS.forEach(h => headers.delete(h));

        const anthropicVersion = req.headers.get('anthropic-version');
        if (providerKey === 'anthropic' && anthropicVersion) {
            headers.set('anthropic-version', anthropicVersion);
        }

        // FIXED STREAM LOGIC: Read body once
        const bodyText = req.method !== 'GET' ? await req.text() : undefined;

        let model = 'unknown';
        if (bodyText) {
            try {
                const json = JSON.parse(bodyText);
                if (json.model) model = json.model;
            } catch {
                // Ignore
            }
        }

        const logDetails = {
            provider: providerKey,
            path: upstreamPath,
            model: model,
            userAgent: req.headers.get('user-agent') || 'Unknown'
        };

        let auditUser = 'API Client';
        let auditSource = 'External API';

        if (enclaveOwner) {
            auditUser = enclaveOwner;
            auditSource = 'Web Dashboard';
        } else {
            // Attempt to link to the Enclave Owner (for Dashboard stats)
            const owner = serverEnclave.getOwner();
            if (owner) {
                auditUser = owner;
                auditSource = 'API Key (Owner Linked)';
            } else if (pribadoKey) {
                auditUser = `Key: ...${pribadoKey.slice(-4)}`;
            }
        }

        try {
            auditService.incrementApiUsage();
            auditService.log(
                'Private API Call',
                auditUser,
                auditSource,
                req.headers.get('x-forwarded-for') || 'Internal',
                logDetails
            );
        } catch (e) {
            console.error('[Proxy] Audit log failed (non-fatal):', e);
        }

        const res = await fetch(targetUrl, {
            method: req.method,
            headers: headers,
            body: bodyText,
            redirect: 'manual' // a redirect could carry the key to another site
        });

        return new NextResponse(res.body, {
            status: res.status,
            statusText: res.statusText,
            headers: res.headers,
        });

    } catch (error) {
        console.error('[Proxy] Error:', error);
        return NextResponse.json({ error: 'Proxy Error' }, { status: 500 });
    }
}
