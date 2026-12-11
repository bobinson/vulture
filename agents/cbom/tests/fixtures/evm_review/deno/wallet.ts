import { Wallet } from "npm:ethers@6";
import { secp256k1 } from "npm:@noble/curves@1.4.0/secp256k1";

export const wallet = new Wallet(Deno.env.get("SIGNER_KEY") ?? "");
export const sign = (hash: Uint8Array, key: Uint8Array) => secp256k1.sign(hash, key);
