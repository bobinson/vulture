import { HDNodeWallet, SigningKey } from "ethers";

export function rawKey(privateKeyHex: string): SigningKey {
  return new SigningKey(privateKeyHex);
}

export function fromPhrase(phrase: string): HDNodeWallet {
  return HDNodeWallet.fromPhrase(phrase);
}
