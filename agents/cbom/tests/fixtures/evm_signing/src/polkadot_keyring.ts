import { Keyring } from "@polkadot/keyring";

export function evmKeyring(): Keyring {
  return new Keyring({ type: "ethereum" });
}
