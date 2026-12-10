import type { TSMClient } from "@sepior/tsmsdkv2";

export function cosign(client: TSMClient, config: object, keyId: string, digest: Uint8Array) {
  return client.ECDSA().sign(config, keyId, [], digest);
}
