import { Keyring } from "@polkadot/keyring";

export const substrate = new Keyring({
  ss58Format: 42,
  type: "sr25519",
});
export const other = { type: "ecdsa" };

export const evm = new Keyring({
  meta: { name: "evm" },
  type: "ethereum",
});
