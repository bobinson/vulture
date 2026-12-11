import secp256k1 from "secp256k1";

export function signDigest(digest: Uint8Array, secretKey: Uint8Array): Uint8Array {
  return secp256k1.ecdsaSign(digest, secretKey).signature;
}
