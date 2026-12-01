const util = require("util");
const { exec } = require("child_process");

const launch = util.promisify(exec);

async function start() {
  await launch("date"); // EXPECT: clean check=cwe.injection.command
}

module.exports = { start };
