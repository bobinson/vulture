import { secp256k1PairFromSeed, secp256k1Sign } from "@polkadot/util-crypto";

export function signWithSeed(seed: Uint8Array, digest: Uint8Array): Uint8Array {
  const pair = secp256k1PairFromSeed(seed);
  return secp256k1Sign(digest, pair);
}
