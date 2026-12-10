import { TSMClient, curves } from "@sepior/tsmsdkv2";

export async function createAndSign(client: TSMClient, config: object, digest: Uint8Array) {
  const keyId = await client.ECDSA().generateKey(config, 1, curves.SECP256K1, "treasury");
  return client.ECDSA().sign(config, keyId, [], digest);
}
