// tokens.mjs — chain metadata and the canonical stablecoin contracts shared by
// the peg and payment-destination services. Keys are lowercase so contract
// lookups are case-insensitive; display strings keep their EIP-55 form.

export const CHAINS = {
  ethereum: {
    id: 1,
    rpc: "https://ethereum-rpc.publicnode.com",
    blockscout: "https://eth.blockscout.com",
    aliases: ["eth", "mainnet", "ethereum mainnet", "l1"],
  },
  sepolia: {
    id: 11155111,
    rpc: "https://ethereum-sepolia-rpc.publicnode.com",
    blockscout: "https://eth-sepolia.blockscout.com",
    aliases: ["eth-sepolia", "sepolia testnet"],
  },
  base: {
    id: 8453,
    rpc: "https://base-rpc.publicnode.com",
    blockscout: "https://base.blockscout.com",
    aliases: ["base mainnet"],
  },
  polygon: {
    id: 137,
    rpc: "https://polygon-bor-rpc.publicnode.com",
    blockscout: "https://polygon.blockscout.com",
    aliases: ["matic", "polygon pos", "polygon mainnet"],
  },
  arbitrum: {
    id: 42161,
    rpc: "https://arbitrum-one-rpc.publicnode.com",
    blockscout: "https://arbitrum.blockscout.com",
    aliases: ["arb", "arbitrum one", "arbitrum mainnet"],
  },
  optimism: {
    id: 10,
    rpc: "https://optimism-rpc.publicnode.com",
    blockscout: "https://optimism.blockscout.com",
    aliases: ["op", "optimism mainnet"],
  },
  bsc: {
    id: 56,
    rpc: "https://bsc-rpc.publicnode.com",
    blockscout: "https://bsc.blockscout.com",
    aliases: ["bnb", "binance smart chain", "bnb smart chain", "bnb chain"],
  },
  avalanche: {
    id: 43114,
    rpc: "https://avalanche-c-chain-rpc.publicnode.com",
    blockscout: "https://avalanche.blockscout.com",
    aliases: ["avax", "avalanche c-chain", "avalanche mainnet"],
  },
  gnosis: {
    id: 100,
    rpc: "https://gnosis-rpc.publicnode.com",
    blockscout: "https://gnosis.blockscout.com",
    aliases: ["xdai", "gnosis chain"],
  },
  linea: {
    id: 59144,
    rpc: "https://linea-rpc.publicnode.com",
    blockscout: "https://linea.blockscout.com",
    aliases: [],
  },
  scroll: {
    id: 534352,
    rpc: "https://scroll-rpc.publicnode.com",
    blockscout: "https://scroll.blockscout.com",
    aliases: [],
  },
};

export function normalizeChain(raw) {
  if (raw == null) return null;
  if (typeof raw !== "string") return null;
  const key = raw.trim().toLowerCase().replace(/[\s_-]+/g, " ");
  if (!key) return null;
  for (const [name, meta] of Object.entries(CHAINS)) {
    if (name === key || meta.aliases.includes(key)) return name;
  }
  const byId = Number(key);
  if (Number.isInteger(byId)) {
    for (const [name, meta] of Object.entries(CHAINS)) if (meta.id === byId) return name;
  }
  return null;
}

// Symbol aliases a caller might send. Keys are computed the same way lookups
// are, so "USD Coin", "usd-coin" and "USDCOIN" all land on USDC.
const SYMBOL_ALIASES = {};
for (const [label, symbol] of [
  ["USDC", "USDC"], ["USD Coin", "USDC"],
  ["USDT", "USDT"], ["Tether", "USDT"], ["Tether USD", "USDT"],
  ["DAI", "DAI"], ["MakerDAO DAI", "DAI"],
  ["PYUSD", "PYUSD"], ["PayPal USD", "PYUSD"],
  ["FDUSD", "FDUSD"], ["First Digital USD", "FDUSD"],
  ["USDE", "USDE"], ["Ethena USDe", "USDE"],
]) {
  SYMBOL_ALIASES[label.toUpperCase().replace(/[^A-Z0-9]/g, "")] = symbol;
}

export const STABLECOIN_SYMBOLS = ["USDC", "USDT", "DAI", "PYUSD", "FDUSD", "USDE"];

export function stablecoinSymbol(raw) {
  if (typeof raw !== "string") return null;
  const key = raw.trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
  return SYMBOL_ALIASES[key] || null;
}

// chain -> symbol -> contract. Lowercase keys for lookup.
export const STABLECOIN_CONTRACTS = {
  ethereum: {
    USDC: "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
    USDT: "0xdac17f958d2ee523a2206206994597c13d831ec7",
    DAI: "0x6b175474e89094c44da98b954eedeac495271d0f",
    PYUSD: "0x6c3ea9036406852006290770bedfcaba0e23a0e8",
    FDUSD: "0xc5f0f7b66764f6ec8c8dff7ba683102295e16409",
    USDE: "0x4c9edd5852cd905f086c759e8383e09bff1e68b3",
  },
  base: {
    USDC: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
  },
  polygon: {
    USDC: "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359",
    USDT: "0xc2132d05d31c914a87c6611c10748aeb04b58e8f",
    DAI: "0x8f3cf7ad23cd3cadbd9735aff958023239c6a063",
  },
  arbitrum: {
    USDC: "0xaf88d065e77c8cc2239327c5edb3a432268e5831",
    USDT: "0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9",
    DAI: "0xda10009cbd5d07dd0cecc66161fc93d7c9000da1",
  },
  optimism: {
    USDC: "0x0b2c639c533813f4aa9d7837caf62653d097ff85",
    USDT: "0x94b008aa00579c1307b0ef2c499ad98a8ce58e58",
    DAI: "0xda10009cbd5d07dd0cecc66161fc93d7c9000da1",
  },
};

const CONTRACT_INDEX = new Map();
for (const [chain, tokens] of Object.entries(STABLECOIN_CONTRACTS)) {
  for (const [symbol, address] of Object.entries(tokens)) {
    CONTRACT_INDEX.set(`${chain}:${address}`, symbol);
    if (!CONTRACT_INDEX.has(address)) CONTRACT_INDEX.set(address, symbol);
  }
}

export function symbolForContract(chain, address) {
  if (typeof address !== "string") return null;
  const a = address.toLowerCase();
  return CONTRACT_INDEX.get(`${chain}:${a}`) || CONTRACT_INDEX.get(a) || null;
}

export function chainForContract(address) {
  if (typeof address !== "string") return null;
  const a = address.toLowerCase();
  for (const [chain, tokens] of Object.entries(STABLECOIN_CONTRACTS)) {
    if (Object.values(tokens).includes(a)) return chain;
  }
  return null;
}

export function contractFor(chain, symbol) {
  const table = STABLECOIN_CONTRACTS[chain];
  if (!table) return null;
  return table[String(symbol).toUpperCase()] || null;
}

export function isAddress(raw) {
  return typeof raw === "string" && /^0x[0-9a-fA-F]{40}$/.test(raw.trim());
}
