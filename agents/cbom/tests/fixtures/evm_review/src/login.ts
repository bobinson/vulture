import { SiweMessage } from "siwe";
import jwt from "jsonwebtoken";

export async function login(text: string, signature: string, token: string, key: string) {
  const message = new SiweMessage(text);
  const result = await message.verify({ signature });
  const again = await new SiweMessage(text).verify({ signature });
  const claims = jwt.verify(token, key);
  return { result, again, claims };
}
