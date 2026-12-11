import { Keyring } from "@polkadot/keyring";

export const evm = new Keyring({
  type: "ethereum",
  ss58Format: 42,
});

export const substrate = new Keyring({
  type: "sr25519",
});
