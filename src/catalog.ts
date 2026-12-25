// The subnets this desk knows, with the service data published on Bittensor mainnet
// (read Dec 24, 2026) and list prices from each service's published pricing document.

export interface SubnetInfo {
  netuid: number;
  name: string;
  role: string;
  service_doc_url: string;
  publisher_hotkey: string;
  api_base: string;
}

export const SUBNETS: Record<number, SubnetInfo> = {
  22: { netuid: 22, name: "Desearch", role: "Live web and X search, sources", service_doc_url: "https://www.desearch.ai/services.json", publisher_hotkey: "5CUu1QhvrfyMDBELUPJLt4c7uJFbi7TKqDHkS1Zz41oD4dyP", api_base: "https://api.desearch.ai" },
  64: { netuid: 64, name: "Chutes", role: "LLM planning and synthesis (OpenAI-compatible)", service_doc_url: "https://api.chutes.ai/gamma/services.json", publisher_hotkey: "5CS3g6nVJM6ouns8n9buN9CzFf2C1YDHVcVGRcxoirKs2xbV", api_base: "https://llm.chutes.ai" },
  67: { netuid: 67, name: "Harnyx", role: "Cited deep research report", service_doc_url: "https://harnyx.ai/services.json", publisher_hotkey: "5Cm4fATsr3S1AUX9WTkwaV1qiYtzPVdRpLWSEDmvvEkoT7Rt", api_base: "https://api.harnyx.ai" },
  84: { netuid: 84, name: "Soren", role: "Spoken brief (text to speech)", service_doc_url: "https://sorenlabs.io/api/gamma/service.json", publisher_hotkey: "5CyAVeE6zUtbQxWD9eeHVVAuHtMgHr9KcCsvibTwWryK1knC", api_base: "https://sorenlabs.io" },
  51: { netuid: 51, name: "Lium", role: "GPU pods (not allowed by this desk's policy)", service_doc_url: "https://lium.io/api/gamma/service.json", publisher_hotkey: "5FTVrwEpjvpNeKwczFtYjs62GHKKLHLCdqCThtj2unZouKg1", api_base: "https://lium.io/api" },
};

export function subnetName(netuid: number): string {
  return SUBNETS[netuid]?.name ?? "SN" + netuid;
}

// List prices (USD), from the published pricing documents on Dec 24, 2026.
export const PRICES = {
  desearch_search_per_item: 0.0003, // $0.30 per 1000 items
  harnyx_task: 0.1, // $0.10 per research task, charged on completion
  soren_per_1k_chars_v4: 0.04,
  soren_per_1k_chars_flash: 0.02,
  // Chutes prices vary per model; these are defaults used for estimates and can be
  // overridden with CHUTES_PRICE_IN_PER_M / CHUTES_PRICE_OUT_PER_M.
  chutes_in_per_m: 0.04,
  chutes_out_per_m: 0.146,
};
