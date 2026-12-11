const inline = new (require("elliptic").ec)("secp256k1");
const Ec = require("elliptic").ec;
const aliased = new Ec("secp256k1");

module.exports = { inline, aliased };
