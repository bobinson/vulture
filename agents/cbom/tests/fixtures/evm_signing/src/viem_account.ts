import { privateKeyToAccount } from "viem/accounts";

export function accountFor(secret: `0x${string}`) {
  return privateKeyToAccount(secret);
}
