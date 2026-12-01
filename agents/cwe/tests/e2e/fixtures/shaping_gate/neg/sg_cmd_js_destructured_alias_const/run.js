const { exec: launch } = require("child_process");

function start() {
  launch("date"); // EXPECT: clean check=cwe.injection.command
}

module.exports = { start };
