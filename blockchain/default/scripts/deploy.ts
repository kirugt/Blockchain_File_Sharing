import { network } from "hardhat";

async function main() {
  const { viem } = await network.connect();

  console.log("Deploying SecureFileStorage...");

  const secureFileStorage = await viem.deployContract(
    "SecureFileStorage"
  );

  console.log(
    "SecureFileStorage deployed at:",
    secureFileStorage.address
  );
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});