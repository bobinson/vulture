import { Wallet, verifyMessage, verifyTypedData } from "@ethersproject/wallet";

export const wallet = new Wallet(process.env.SIGNER_KEY ?? "");
export const who = (message: string, signature: string) => verifyMessage(message, signature);
export const typed = (d: object, t: object, v: object, s: string) => verifyTypedData(d, t, v, s);
