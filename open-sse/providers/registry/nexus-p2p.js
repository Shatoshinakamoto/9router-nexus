// nexus-p2p-network gateway (decentralized peer network, OpenAI-compatible).
// The gateway URL is per connection (providerSpecificData.baseUrl); routing choices (tier,
// engine lane, trust, distributed pool) come from providerSpecificData.p2pSelector or a
// "#selector" suffix on the model id. Executor: executors/nexus-p2p.js.
// Docs: docs/features/nexus-p2p-network.md.
export default {
  id: "nexus-p2p",
  priority: 55,
  alias: "nexus-p2p",
  aliases: ["p2p", "nexus-network"],
  uiAlias: "p2p",
  display: {
    name: "NEXUS P2P Network",
    icon: "hub",
    color: "#14B8A6",
    textIcon: "NP",
    website: "https://github.com/Shatoshinakamoto/nexus-p2p-network",
    notice: {
      text: "Routes to peers on a nexus-p2p-network gateway. Sign in with your account or set the gateway URL and its API key; pick tier, engine or trust with the routing defaults or a #selector on the model id (e.g. qwen2.5:7b#tier=apex,engine=nexus-native).",
    },
  },
  category: "apikey",
  authType: "apikey",
  authModes: ["apikey", "oauth"],
  // NSR-8: sign-in with a universal account (services/nexusP2pAuth.js). Its access token lives 5 minutes, so the usual
  // 5-minute lead would renew it on every request. An unused connection is left alone by the background renewal.
  oauth: { refreshLeadMs: 60_000, refreshOnDemand: true },
  transport: {
    // Default only; the executor uses the connection's gateway URL.
    baseUrl: "http://127.0.0.1:8080/v1/chat/completions",
    format: "openai",
    // A cold peer may need to load a model before it answers headers.
    timeoutMs: 180000,
  },
  // The live catalogue comes from the gateway's /v1/models; these are starting points only.
  models: [
    { id: "combo:auto", name: "Gateway auto combo" },
    // NSR-5: route choices for clients that can only pick from a list.
    { id: "combo:auto#route=climb-up", name: "Gateway auto combo (climb up the tiers)" },
    { id: "combo:auto#route=climb-down", name: "Gateway auto combo (climb down the tiers)" },
    { id: "combo:auto#distributed", name: "Gateway auto combo (split across the model pool)" },
  ],
  // Any catalogue id (and any "#selector" suffix) is accepted and checked by the executor.
  passthroughModels: true,
};
