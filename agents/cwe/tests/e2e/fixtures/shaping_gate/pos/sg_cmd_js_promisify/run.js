const util = require("util");
const { exec } = require("child_process");

const launch = util.promisify(exec);

async function start(req) {
  await launch(req.query.c); // EXPECT: finding check=cwe.injection.command
}

module.exports = { start };
