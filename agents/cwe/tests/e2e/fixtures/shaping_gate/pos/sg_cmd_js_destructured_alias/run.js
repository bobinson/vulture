const { exec: launch } = require("child_process");

function start(req) {
  launch(req.query.c); // EXPECT: finding check=cwe.injection.command
}

module.exports = { start };
