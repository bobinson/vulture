import { verifyMessage } from "ethers";
import { SiweMessage } from "siwe";

export function signerOf(message: string, signature: string): string {
  return verifyMessage(message, signature);
}

export async function checkLogin(raw: string, signature: string) {
  const message = new SiweMessage(raw);
  return message.verify({ signature });
}
