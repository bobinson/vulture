import { SiweMessage } from "siwe";
import jwt from "jsonwebtoken";

export class Session {
  msg?: SiweMessage;

  async open(text: string, signature: string) {
    this.msg = new SiweMessage(text);
    return this.msg.verify({ signature });
  }
}

export async function login(text: string, signature: string, token: string, key: string) {
  const typed: SiweMessage = new SiweMessage(text);
  const a = await typed.verify({ signature });
  const m = new SiweMessage(text); const b = await m.verify({ signature });
  const c = await new SiweMessage(JSON.parse(text)).verify({ signature });
  const d = await (new SiweMessage(text)).verify({ signature });
  const claims = jwt.verify(token, key);
  return { a, b, c, d, claims };
}

export async function unbound(text: string, signature: string, msg: SiweMessage) {
  const e = await msg.verify({ signature });
  const f = await late.verify({ signature }); const late = new SiweMessage(text);
  return { e, f };
}
