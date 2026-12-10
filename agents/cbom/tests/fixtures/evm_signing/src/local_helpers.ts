// Local stand-ins named like ethers, viem and secp256k1 helpers; no such package is imported.
class Wallet {
  constructor(readonly owner: string) {}
}

class Keyring {
  constructor(readonly options: { type: string }) {}
}

function verifyMessage(text: string): boolean {
  return text.length > 0;
}

function ecdsaSign(value: string): string {
  return value;
}

const secp = { sign: (value: string) => value };

export const demoWallet = new Wallet("alice");
export const demoKeyring = new Keyring({ type: "ethereum" });
export const accepted = verifyMessage("hello");
export const signed = ecdsaSign("hello");
export const echoed = secp.sign("hello");
