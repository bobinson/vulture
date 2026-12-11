import { recoverAddress } from "@ethersproject/transactions";

export const sender = (digest: string, signature: string) => recoverAddress(digest, signature);
