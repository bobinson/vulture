import { SigningKey } from "@ethersproject/signing-key";

export const signingKey = (privateKey: string) => new SigningKey(privateKey);
