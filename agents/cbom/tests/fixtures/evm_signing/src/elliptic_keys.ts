import { ec as EC } from "elliptic";

const curve = new EC("secp256k1");

export function newKeyPair() {
  return curve.genKeyPair();
}
