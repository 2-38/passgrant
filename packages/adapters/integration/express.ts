import express from "express";
import { getPassgrantContext, passgrantExpress, passgrantExpressProtocol } from "@passgrant/adapters/express";
import { protocol, route } from "./common.js";

export const app = express();
app.use(passgrantExpressProtocol(protocol));
const api = express.Router();
api.post("/deploy",
  express.raw({ type: () => true, inflate: false, limit: route.maxBodyBytes }),
  passgrantExpress(route),
  (req, res) => {
    const ctx = getPassgrantContext(req);
    res.json({ subject: ctx.subject, bytes: [...ctx.bodyBytes] });
  },
);
app.use("/api", api);
app.post("/public", express.json(), (req, res) => res.send(req.body.message));
