import "secp256k1";
import crypto from "node:crypto";

export const compressed = (key: string) => crypto.ECDH.convertKey(key, "secp256k1", "hex");
export const curve = "secp256k1";
