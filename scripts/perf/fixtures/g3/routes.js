// Perf fixture: a route with no auth that looks a row up by a request id. Its
// finding's mitigation would live in the route wiring, so finalize builds the
// route model, the part of a changed-files run that grows with the repository.
const express = require("express");
const { Order } = require("./models");

const router = express.Router();

router.get("/orders/:id", async (req, res) => {
  const order = await Order.findOne({ where: { id: req.params.id } });
  res.json(order);
});

module.exports = router;
