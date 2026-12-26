/**
 * easyChoices.js — what the dashboard can offer in a text field, and where things are (UIX-32).
 *
 * Purpose: pure rules behind `Input choices={...}`, the "Go to" search (Ctrl+K) and the first steps on the start page.
 * Inputs / trust boundary: names from the local API (models, connections) and typed text. Both are only compared and
 * shown as text by React; a picked choice fills a field and passes the same checks as typed text (CWE-20, CWE-79).
 * Security: plain substring search, no patterns made from input (CWE-1333), capped lists (CWE-400). No choice list may
 * ever hold a key or token. No dependencies.
 */

/** Most rows a list shows; typing narrows a longer one. */
export const MAX_CHOICES = 60;

/** @param {string|{value:string,label?:string,note?:string}} c */
const asChoice = (c) => (typeof c === "string" ? { value: c } : c);

/**
 * Choices that contain every typed word, each value once, at most MAX_CHOICES.
 * @param {Array<string|{value:string,label?:string,note?:string}>} choices
 * @param {string} query typed text; "" keeps all
 */
export function filterChoices(choices, query) {
  const words = String(query ?? "").toLowerCase().split(/\s+/).filter(Boolean).slice(0, 8);
  const seen = new Set();
  const out = [];
  for (const raw of choices || []) {
    const c = asChoice(raw);
    if (!c || typeof c.value !== "string" || c.value === "" || seen.has(c.value)) continue;
    const text = `${c.value} ${c.label || ""} ${c.note || ""}`.toLowerCase();
    if (!words.every((w) => text.includes(w))) continue;
    seen.add(c.value);
    out.push(c);
    if (out.length >= MAX_CHOICES) break;
  }
  return out;
}

/** The entry being typed in a field that holds several values. */
export function lastEntry(value, separator) {
  return String(value ?? "").split(separator).pop().trim();
}

/**
 * Puts a picked value into a field with several values.
 * @param {boolean} typing true replaces the entry being typed, false adds a new one
 * A `key=value` pick replaces an earlier entry with the same key, because such a key may be there only once.
 */
export function pickInto(value, picked, separator, typing) {
  const parts = String(value ?? "").split(separator).map((p) => p.trim()).filter(Boolean);
  if (typing) parts.pop();
  const eq = picked.indexOf("=");
  const kept = parts.filter((p) => p !== picked && !(eq > 0 && p.startsWith(picked.slice(0, eq + 1))));
  return [...kept, picked].join(separator === "," ? "," : separator);
}

// ---- Choice lists. They are suggestions: the field takes any text, and the server checks it as before.

export const KEY_NAMES = ["Laptop", "Desktop", "Claude Code", "Codex", "Cursor", "Testing", "Team"];
export const TOKEN_LIMITS = [
  { value: "100000", label: "100 thousand" }, { value: "1000000", label: "1 million" },
  { value: "10000000", label: "10 million" }, { value: "100000000", label: "100 million" },
];
export const USD_LIMITS = ["1", "5", "10", "25", "50", "100"].map((v) => ({ value: v, label: `$${v}` }));
export const SPEND_PER_REQUEST = ["0.01", "0.05", "0.10", "0.50", "1.00"].map((v) => ({ value: v, label: `$${v}` }));
export const SPEND_PER_DAY = ["1", "5", "10", "25"].map((v) => ({ value: v, label: `$${v}` }));

/** AWS regions with Bedrock that people use most; any other region can be typed. */
export const AWS_REGIONS = [
  { value: "us-east-1", note: "N. Virginia" }, { value: "us-east-2", note: "Ohio" }, { value: "us-west-2", note: "Oregon" },
  { value: "ca-central-1", note: "Canada" }, { value: "sa-east-1", note: "São Paulo" },
  { value: "eu-west-1", note: "Ireland" }, { value: "eu-west-2", note: "London" }, { value: "eu-west-3", note: "Paris" },
  { value: "eu-central-1", note: "Frankfurt" }, { value: "eu-north-1", note: "Stockholm" },
  { value: "ap-south-1", note: "Mumbai" }, { value: "ap-southeast-1", note: "Singapore" },
  { value: "ap-southeast-2", note: "Sydney" }, { value: "ap-northeast-1", note: "Tokyo" }, { value: "ap-northeast-2", note: "Seoul" },
];
/** The two regions that the Kiro service itself runs in (open-sse/config/kiroConstants.js, KIRO_RUNTIME_REGIONS). */
export const KIRO_REGIONS = AWS_REGIONS.filter((r) => r.value === "us-east-1" || r.value === "eu-central-1");

export const AZURE_VERSIONS = [
  { value: "2024-10-01-preview", note: "used when the field is empty" },
  { value: "2024-10-21", note: "stable" },
  { value: "2025-04-01-preview", note: "preview" },
];

/** Routing defaults of a nexus-p2p gateway (grammar and allowed values: open-sse/services/nexusP2p.js). */
export const P2P_ROUTING = [
  { value: "engine=auto", note: "the gateway picks the engine" },
  { value: "engine=nexus-native", note: "NEXUS Runtime only" },
  { value: "engine=ollama", note: "Ollama only" },
  { value: "trust=public", note: "any node" },
  { value: "trust=trusted", note: "only trusted nodes" },
  { value: "trust=private", note: "only your private nodes" },
  { value: "route=climb-up", note: "try smaller computers first" },
  { value: "route=climb-down", note: "try larger computers first" },
  { value: "distributed", note: "models split over several computers" },
];

export const P2P_GATEWAYS = [{ value: "http://127.0.0.1:8080", note: "a gateway on this computer" }];
export const OLLAMA_HOSTS = [
  { value: "http://localhost:11434", note: "Ollama on this computer" },
  { value: "http://host.docker.internal:11434", note: "Ollama on the host, when 9Router runs in Docker" },
];

/** Servers with an OpenAI-compatible API on their usual port. `name` and `prefix` fill those fields when empty. */
export const LOCAL_SERVERS = [
  { value: "http://localhost:1234/v1", label: "LM Studio", note: "http://localhost:1234/v1", name: "LM Studio", prefix: "lmstudio" },
  { value: "http://127.0.0.1:11435/v1", label: "NEXUS Proxy", note: "http://127.0.0.1:11435/v1", name: "NEXUS Proxy", prefix: "nexusproxy" },
  { value: "http://127.0.0.1:11436/v1", label: "NEXUS Runtime", note: "http://127.0.0.1:11436/v1", name: "NEXUS Runtime", prefix: "nexusrt" },
  { value: "http://localhost:8000/v1", label: "vLLM", note: "http://localhost:8000/v1", name: "vLLM", prefix: "vllmlocal" },
  { value: "http://localhost:8080/v1", label: "llama.cpp server", note: "http://localhost:8080/v1", name: "llama.cpp", prefix: "llamacpp" },
  { value: "http://localhost:4000/v1", label: "LiteLLM", note: "http://localhost:4000/v1", name: "LiteLLM", prefix: "litellm" },
];

/** Services with an OpenAI-compatible embeddings API, then the servers above. */
export const EMBEDDING_SERVERS = [
  { value: "https://api.voyageai.com/v1", label: "Voyage AI", note: "https://api.voyageai.com/v1", name: "Voyage AI", prefix: "voyageembed" },
  { value: "https://api.jina.ai/v1", label: "Jina AI", note: "https://api.jina.ai/v1", name: "Jina AI", prefix: "jinaembed" },
  { value: "https://api.mistral.ai/v1", label: "Mistral", note: "https://api.mistral.ai/v1", name: "Mistral embeddings", prefix: "mistralembed" },
  ...LOCAL_SERVERS,
];

export const PROXY_URLS = [
  { value: "http://127.0.0.1:7890", note: "usual port of Clash" },
  { value: "http://127.0.0.1:7897", note: "usual port of Clash Verge" },
  { value: "http://127.0.0.1:8080", note: "usual port of an HTTP proxy" },
  { value: "socks5://127.0.0.1:1080", note: "usual port of a SOCKS proxy" },
];
export const NO_PROXY = [
  { value: "localhost", note: "this computer" }, { value: "127.0.0.1", note: "this computer" }, { value: "::1", note: "this computer, IPv6" },
  { value: ".local", note: "names in the home network" }, { value: ".internal", note: "company names" },
];

export const OIDC_SCOPES = [
  { value: "openid", note: "needed" }, { value: "profile", note: "name" }, { value: "email", note: "mail address" },
];
export const SAML_EMAIL = [
  { value: "email" }, { value: "mail" },
  { value: "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", note: "Microsoft Entra ID" },
];
export const SAML_NAME = [
  { value: "name" }, { value: "displayName" },
  { value: "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name", note: "Microsoft Entra ID" },
];
export const LANGUAGES = [
  ["en", "English"], ["es", "Spanish"], ["fr", "French"], ["de", "German"], ["it", "Italian"], ["pt", "Portuguese"],
  ["nl", "Dutch"], ["pl", "Polish"], ["ru", "Russian"], ["uk", "Ukrainian"], ["tr", "Turkish"], ["ar", "Arabic"],
  ["hi", "Hindi"], ["vi", "Vietnamese"], ["th", "Thai"], ["id", "Indonesian"], ["ja", "Japanese"], ["ko", "Korean"], ["zh", "Chinese"],
].map(([value, label]) => ({ value, label: `${label} (${value})` }));
export const MILLISECONDS = [
  { value: "1000", label: "1 second" }, { value: "3000", label: "3 seconds" }, { value: "10000", label: "10 seconds" }, { value: "30000", label: "30 seconds" },
];
export const PXPIPE_CHARS = ["10000", "25000", "50000", "100000"];

// ---- The search over pages (Ctrl+K)

/** Every page of the dashboard and what people come to do there, in their words. */
export const PLACES = [
  { href: "/dashboard/endpoint", title: "Endpoint & Key", text: "The address and the keys that your apps use. Create, limit, pause or delete a key." },
  { href: "/dashboard/endpoint", title: "Reach 9Router from outside", text: "Tunnel and Tailscale." },
  { href: "/dashboard/providers", title: "Providers", text: "Connect an account, an API key or a server on this computer." },
  { href: "/dashboard/providers", title: "Add LM Studio, vLLM or llama.cpp", text: "Any OpenAI-compatible server, with Add compatible." },
  { href: "/dashboard/combos", title: "Combo & Vision Adapter", text: "One name for several models, with a fallback when one fails." },
  { href: "/dashboard/usage", title: "Usage", text: "Requests, tokens, costs and errors." },
  { href: "/dashboard/quota", title: "Quota Tracker", text: "How much is left of each account." },
  { href: "/dashboard/token-saver", title: "Token Saver", text: "Shorten prompts and tool results to spend less." },
  { href: "/dashboard/network-wallet", title: "Network Wallet", text: "Pay jobs on the NEXUS network within your own limits." },
  { href: "/dashboard/cli-tools", title: "CLI Tools", text: "Set up Claude Code, Codex, OpenCode, Cline, Hermes and others with one button." },
  { href: "/dashboard/media-providers/image", title: "Image providers", text: "Make and change pictures." },
  { href: "/dashboard/media-providers/video", title: "Video providers", text: "Make videos." },
  { href: "/dashboard/media-providers/tts", title: "Text to speech", text: "Voices." },
  { href: "/dashboard/media-providers/stt", title: "Speech to text", text: "Write down recordings." },
  { href: "/dashboard/media-providers/embedding", title: "Embedding providers", text: "Vectors for search." },
  { href: "/dashboard/media-providers/web", title: "Web Fetch & Search", text: "Let models read and search the web." },
  { href: "/dashboard/proxy-pools", title: "Proxy Pools", text: "Send requests through a proxy or a relay." },
  { href: "/dashboard/skills", title: "Skills", text: "Links that teach an AI how to use 9Router." },
  { href: "/dashboard/settings/pricing", title: "Pricing", text: "Prices that the cost numbers use." },
  { href: "/dashboard/console-log", title: "Console Log", text: "What the server writes while it works." },
  { href: "/dashboard/profile", title: "Settings", text: "Password, sign-in with SSO, theme, outbound proxy, backup." },
];

/** Pages that contain every typed word; a title that starts with the text comes first. */
export function findPlaces(query) {
  const words = String(query ?? "").toLowerCase().split(/\s+/).filter(Boolean).slice(0, 8);
  const hit = PLACES.filter((p) => { const t = `${p.title} ${p.text}`.toLowerCase(); return words.every((w) => t.includes(w)); });
  if (!words.length) return hit;
  const rank = (p) => { const t = p.title.toLowerCase(); return t.startsWith(words[0]) ? 0 : words.every((w) => t.includes(w)) ? 1 : 2; };
  return hit.map((p, i) => [rank(p), i, p]).sort((a, b) => a[0] - b[0] || a[1] - b[1]).map((x) => x[2]);
}
