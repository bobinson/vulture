import { ethers } from "hardhat";

export async function main(key: string, message: string, signature: string) {
  const deployer = new ethers.Wallet(key, ethers.provider);
  const signer = ethers.verifyMessage(message, signature);
  return { deployer, signer };
}
