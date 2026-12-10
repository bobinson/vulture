let ethers;
try {
  ({ ethers } = require("ethers"));
} catch (err) {
  console.error("install the signing package first", err);
  process.exit(1);
}

const deployer = new ethers.Wallet(process.env.DEPLOYER_KEY);
console.log(deployer.address);
