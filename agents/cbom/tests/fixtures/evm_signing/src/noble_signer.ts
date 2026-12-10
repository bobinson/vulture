import { secp256k1 } from "@noble/curves/secp256k1";

export function freshKey(): Uint8Array {
  return secp256k1.utils.randomSecretKey();
}

export function signHash(hash: Uint8Array, secretKey: Uint8Array) {
  return secp256k1.sign(hash, secretKey);
}
