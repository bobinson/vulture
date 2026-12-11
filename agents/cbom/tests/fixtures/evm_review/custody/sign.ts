import { TSMClient } from "@sepior/tsmsdkv2";

export async function signDigest(client: TSMClient, sessionId: string, keyId: string, digest: Uint8Array) {
  return client.ECDSA().sign(sessionId, keyId, [0], digest);
}
