// Decides where a real API key may be sent. A Pribado key works only with the
// provider it was activated for, never with a destination chosen by the caller.

const PROVIDER_URLS = new Map<string, string>([
    ['openai', 'https://api.openai.com'],
    ['anthropic', 'https://api.anthropic.com/v1'],
    ['google', 'https://generativelanguage.googleapis.com/v1beta'],
    ['groq', 'https://api.groq.com/openai'],
    ['mistral', 'https://api.mistral.ai'],
    ['deepseek', 'https://api.deepseek.com'],
    ['qwen', 'https://dashscope-intl.aliyuncs.com/compatible-mode'],
    ['openrouter', 'https://openrouter.ai/api'],
    ['brave', 'https://api.search.brave.com/res/v1'],
    ['tavily', 'https://api.tavily.com'],
    ['exa', 'https://api.exa.ai'],
    ['serper', 'https://google.serper.dev'],
]);

const DEFAULT_URL = 'https://api.openai.com/v1';

export interface ProxyRoute {
    provider: string;
    /** Null for Supabase, whose address is stored with each key. */
    baseUrl: string | null;
    path: string;
}

/** Reads the provider from the request path. Unknown names go to OpenAI, as before. */
export function resolveRoute(segments: string[]): ProxyRoute {
    const [name, ...rest] = segments;
    if (name === 'supabase') return { provider: name, baseUrl: null, path: rest.join('/') };

    const baseUrl = PROVIDER_URLS.get(name);
    if (baseUrl) return { provider: name, baseUrl, path: rest.join('/') };
    return {
        provider: 'openai',
        baseUrl: DEFAULT_URL,
        path: (name === 'default' ? rest : segments).join('/'),
    };
}

/** Returns the https origin of an address, or null if it is not a plain https address. */
export function httpsOrigin(address: string): string | null {
    try {
        const url = new URL(address.trim());
        if (url.protocol !== 'https:' || url.username || url.password) return null;
        return url.origin;
    } catch {
        return null;
    }
}

/** Supabase's JWT keys name the project they belong to. Newer sb_ keys do not. */
export function supabaseOriginFromKey(realKey: string): string | null {
    try {
        const { ref } = JSON.parse(Buffer.from(realKey.split('.')[1], 'base64url').toString('utf8'));
        return typeof ref === 'string' && /^[a-z0-9]+$/.test(ref) ? `https://${ref}.supabase.co` : null;
    } catch {
        return null;
    }
}
