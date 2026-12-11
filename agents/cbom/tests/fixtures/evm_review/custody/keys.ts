import { TSMClient, curves } from "@sepior/tsmsdkv2";

export async function newKey(client: TSMClient, sessionId: string) {
  return client.ECDSA().generateKey(sessionId, 1, curves.SECP256K1, "");
}
