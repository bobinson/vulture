import * as ethers from "ethers";

export const hotWallet = new ethers.Wallet(process.env.HOT_WALLET_KEY as string);
export const burner = ethers.Wallet.createRandom();
