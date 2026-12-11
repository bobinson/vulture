import {
  JsonRpcProvider,
  Wallet,
} from "ethers";
import { withRetry } from "./retry";
const provider = new JsonRpcProvider(process.env.RPC_URL);

export const settler = new Wallet(process.env.SETTLER_KEY as string, provider);
